package serviceproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
)

func TestDirectTransportCredentialIsolationRedirectBlockSSEAndWebSocket(t *testing.T) {
	// Ensure HTTP_PROXY environment variables are NEVER used to bypass direct target verification.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/inspect":
			w.Header().Add("Set-Cookie", "_tenon_gw_sess_fake=evil; Path=/")
			w.Header().Add("Set-Cookie", "broad_cookie=evil; Domain=.example.test; Path=/")
			w.Header().Add("Set-Cookie", "app_cookie=good; Path=/")
			w.Header().Set("X-Tenon-Internal-Secret", "leak")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth":         r.Header.Get("Authorization"),
				"cookie":       r.Header.Get("Cookie"),
				"tenon_hdr":    r.Header.Get("X-Tenon-Gateway-Secret"),
				"sm_hdr":       r.Header.Get("X-SM-Trusted-Ingress-Token"),
				"forwarded_by": r.Header.Get("X-Forwarded-Host"),
			})
		case "/evil-redirect":
			w.Header().Set("Location", "https://panel.example.test/steal")
			w.WriteHeader(http.StatusFound)
		case "/good-redirect":
			w.Header().Set("Location", "/local/next")
			w.WriteHeader(http.StatusFound)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			for i := 0; i < 3; i++ {
				_, _ = w.Write([]byte("data: chunk-" + strconv.Itoa(i) + "\n\n"))
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(20 * time.Millisecond)
			}
		case "/ws":
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			for {
				mt, msg, err := c.ReadMessage()
				if err != nil {
					return
				}
				_ = c.WriteMessage(mt, append([]byte("direct:"), msg...))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	streams := NewStreamRegistry(StreamLimits{})
	store := NewStateStore("gw-a", "http://panel.internal", "sec", streams, rdb, nil, 5*time.Second)
	store.InstallSnapshot(SnapshotPayload{
		Revision: 1,
		Policies: []PolicyEntry{{
			ID:            "pol-pub",
			OwnerPluginID: "test_plugin",
			Service:       "docs",
			Version:       1,
			Enabled:       true,
			AllowPublic:   true,
			OutageMode:    OutageModeDeny,
			TargetRules: []TargetRule{{
				Binding:      "docs_backend",
				Transport:    "direct",
				ProofKind:    "grant",
				AllowedCIDRs: []string{"127.0.0.1/32"},
				Ports:        []any{port},
				Scheme:       "http",
			}},
		}},
		Endpoints: []EndpointEntry{{
			ID:            "ep-pub",
			PolicyID:      "pol-pub",
			OwnerPluginID: "test_plugin",
			Service:       "docs",
			BindingName:   "docs_backend",
			Transport:     "direct",
			Generation:    1,
			Scheme:        "http",
			TargetHost:    "127.0.0.1",
			TargetPort:    port,
		}},
		Routes: []RouteEntry{{
			ID:                 "rt-pub",
			PolicyID:           "pol-pub",
			PolicyVersion:      1,
			OwnerPluginID:      "test_plugin",
			Service:            "docs",
			HostAscii:          "docs.apps.example.test",
			EndpointID:         "ep-pub",
			EndpointGeneration: 1,
			ResourceID:         "__static__:docs",
			PathPrefix:         "/",
			Access:             "public",
			Protocols:          []string{"http", "websocket"},
			Version:            1,
			State:              "active",
		}},
	}, time.Now().UTC())

	gwSrv := NewServer(ServerOptions{
		GatewayID: "gw-a",
		State:     store,
		Auth:      NewAuthManager(AuthOptions{PanelPublicURL: "https://panel.example.test", Redis: rdb}),
		Streams:   streams,
		Direct:    NewDirectTransport(DirectTransportOptions{}),
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = gwSrv.ListenAndServe(ctx, ln) }()

	gwBase := "http://" + ln.Addr().String()
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Credential isolation & Set-Cookie filtering
	req, _ := http.NewRequest(http.MethodGet, gwBase+"/inspect", nil)
	req.Host = "docs.apps.example.test"
	req.Header.Set("Authorization", "Bearer panel-jwt-must-not-leak")
	req.Header.Set("Cookie", "_tenon_gw_sess_abc=secret; user_pref=compact")
	req.Header.Set("X-Tenon-Gateway-Secret", "internal-secret")
	req.Header.Set("X-SM-Trusted-Ingress-Token", "ingress-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&got)
	_ = resp.Body.Close()

	if got["auth"] != "" || got["tenon_hdr"] != "" || got["sm_hdr"] != "" {
		t.Fatalf("leaked sensitive headers to upstream: %+v", got)
	}
	if strings.Contains(got["cookie"], "_tenon_gw_") || !strings.Contains(got["cookie"], "user_pref=compact") {
		t.Fatalf("unexpected upstream Cookie header: %q", got["cookie"])
	}
	setCookies := resp.Header.Values("Set-Cookie")
	if len(setCookies) != 1 || !strings.HasPrefix(setCookies[0], "app_cookie=good") {
		t.Fatalf("expected reserved and broad-Domain Set-Cookie stripped, got %v", setCookies)
	}
	if resp.Header.Get("X-Tenon-Internal-Secret") != "" {
		t.Fatal("expected upstream X-Tenon-* response header stripped")
	}

	// 2. Cross-boundary Location redirect blocked (502), same-host relative redirect allowed (302)
	badRedirReq, _ := http.NewRequest(http.MethodGet, gwBase+"/evil-redirect", nil)
	badRedirReq.Host = "docs.apps.example.test"
	badRedirResp, err := client.Do(badRedirReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badRedirResp.Body.Close()
	if badRedirResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 blocking cross-host upstream redirect, got %d", badRedirResp.StatusCode)
	}

	goodRedirReq, _ := http.NewRequest(http.MethodGet, gwBase+"/good-redirect", nil)
	goodRedirReq.Host = "docs.apps.example.test"
	goodRedirResp, err := client.Do(goodRedirReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = goodRedirResp.Body.Close()
	if goodRedirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 for relative redirect, got %d", goodRedirResp.StatusCode)
	}

	// 3. SSE streaming flush without whole-body buffering
	sseReq, _ := http.NewRequest(http.MethodGet, gwBase+"/sse", nil)
	sseReq.Host = "docs.apps.example.test"
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(sseResp.Body)
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			lines = append(lines, line)
		}
	}
	_ = sseResp.Body.Close()
	if len(lines) != 3 {
		t.Fatalf("expected 3 streamed SSE events, got %v", lines)
	}

	// 4. WebSocket upgrade full-duplex echo & stream count return to 0 after close
	wsDialer := websocket.Dialer{}
	wsHeaders := http.Header{
		"Host":   []string{"docs.apps.example.test"},
		"Origin": []string{"https://docs.apps.example.test"},
	}
	wsConn, _, err := wsDialer.Dial("ws://"+ln.Addr().String()+"/ws", wsHeaders)
	if err != nil {
		t.Fatalf("WebSocket dial failed: %v", err)
	}
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, msg, err := wsConn.ReadMessage()
	if err != nil || string(msg) != "direct:hello" {
		t.Fatalf("unexpected WS echo: msg=%q err=%v", string(msg), err)
	}
	_ = wsConn.Close()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && streams.ActiveCount() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if streams.ActiveCount() != 0 {
		t.Fatalf("expected active stream count to return to 0, got %d", streams.ActiveCount())
	}

	// 5. Blocked targets: metadata IP 169.254.169.254 and reserved port 6379 MUST be rejected by ResolveAndPinDialAddr
	dt := NewDirectTransport(DirectTransportOptions{})
	metaPol := &PolicyEntry{
		TargetRules: []TargetRule{{
			Binding:      "b",
			Transport:    "direct",
			AllowedCIDRs: []string{"0.0.0.0/0"},
			Ports:        []any{80, 6379},
		}},
	}
	if _, err := dt.ResolveAndPinDialAddr(ctx, metaPol, &EndpointEntry{BindingName: "b", TargetHost: "169.254.169.254", TargetPort: 80}); err == nil {
		t.Fatal("metadata IP 169.254.169.254 must never pass ResolveAndPinDialAddr")
	}
	if _, err := dt.ResolveAndPinDialAddr(ctx, metaPol, &EndpointEntry{BindingName: "b", TargetHost: "127.0.0.1", TargetPort: 6379}); err == nil {
		t.Fatal("reserved Redis port 6379 must never pass ResolveAndPinDialAddr")
	}
}
