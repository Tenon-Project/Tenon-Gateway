package wsbridge

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"tenon/gateway/internal/events"
	"tenon/gateway/internal/telemetry"
	"tenon/gateway/internal/tunnel"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

type stubTunnelResolver struct {
	nodeUUID string
	cc       *grpc.ClientConn
	sess     *tunnel.NodeSession
}

func (s *stubTunnelResolver) GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool) {
	if nodeUUID == s.nodeUUID && s.cc != nil {
		return s.sess, s.cc, true
	}
	return nil, nil, false
}

func (s *stubTunnelResolver) ConnectedCount() uint32 {
	if s.cc != nil {
		return 1
	}
	return 0
}

type mockNodeTerminalServer struct {
	nodev1.UnimplementedTerminalServiceServer
	mu            sync.Mutex
	requireSign   bool
	nodeSignKey   string
	verifiedFirst bool
	firstCreate   *nodev1.TerminalCreateSession
	received      []string
	sessionID     string
	resizeCols    uint32
	resizeRows    uint32
}

func (m *mockNodeTerminalServer) verifyFirstFrameSignature(ctx context.Context, first *nodev1.TerminalClientFrame) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing metadata")
	}
	tsVals := md.Get("x-tenon-sign-ts")
	nonceVals := md.Get("x-tenon-sign-nonce")
	hmacVals := md.Get("x-tenon-sign-hmac")
	if len(tsVals) == 0 || len(nonceVals) == 0 || len(hmacVals) == 0 {
		return status.Error(codes.Unauthenticated, "missing signature metadata")
	}
	tsFloat, err := strconv.ParseFloat(tsVals[0], 64)
	if err != nil || math.Abs(float64(time.Now().Unix())-tsFloat) > 300 {
		return status.Error(codes.Unauthenticated, "invalid signature timestamp")
	}
	if len(nonceVals[0]) < 16 {
		return status.Error(codes.Unauthenticated, "invalid nonce")
	}

	wireBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(first)
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	sum := sha512.Sum512(wireBytes)
	payloadHash := hex.EncodeToString(sum[:])
	msg := fmt.Sprintf("/tenon.node.v1.TerminalService/OpenSession:%s:%s:%s", tsVals[0], nonceVals[0], payloadHash)

	mac := hmac.New(sha512.New, []byte(m.nodeSignKey))
	_, _ = mac.Write([]byte(msg))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(hmacVals[0])) {
		return status.Error(codes.PermissionDenied, "HMAC-SHA512 mismatch")
	}
	return nil
}

func (m *mockNodeTerminalServer) OpenSession(stream grpc.BidiStreamingServer[nodev1.TerminalClientFrame, nodev1.TerminalServerFrame]) error {
	firstChecked := false
	for {
		frame, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if !firstChecked {
			firstChecked = true
			if m.requireSign {
				if err := m.verifyFirstFrameSignature(stream.Context(), frame); err != nil {
					return err
				}
				m.mu.Lock()
				m.verifiedFirst = true
				m.mu.Unlock()
			}
		}
		switch f := frame.Frame.(type) {
		case *nodev1.TerminalClientFrame_CreateSession:
			m.mu.Lock()
			m.firstCreate = f.CreateSession
			m.mu.Unlock()
			if err := stream.Send(&nodev1.TerminalServerFrame{
				Frame: &nodev1.TerminalServerFrame_SessionCreated{
					SessionCreated: &nodev1.TerminalSessionCreated{
						Index: f.CreateSession.Index,
						Uuid:  m.sessionID,
					},
				},
			}); err != nil {
				return err
			}
		case *nodev1.TerminalClientFrame_Input:
			m.mu.Lock()
			m.received = append(m.received, f.Input.Command)
			m.mu.Unlock()
			if err := stream.Send(&nodev1.TerminalServerFrame{
				Frame: &nodev1.TerminalServerFrame_Output{
					Output: &nodev1.TerminalOutput{
						Uuid:   m.sessionID,
						Data:   []byte("ECHO:" + f.Input.Command),
						Output: "ECHO:" + f.Input.Command,
					},
				},
			}); err != nil {
				return err
			}
		case *nodev1.TerminalClientFrame_Resize:
			m.mu.Lock()
			m.resizeCols = f.Resize.Cols
			m.resizeRows = f.Resize.Rows
			m.mu.Unlock()
		case *nodev1.TerminalClientFrame_CloseSession:
			_ = stream.Send(&nodev1.TerminalServerFrame{
				Frame: &nodev1.TerminalServerFrame_SessionClosed{
					SessionClosed: &nodev1.TerminalSessionClosed{
						Uuid:   m.sessionID,
						Reason: "node closed",
					},
				},
			})
			return nil
		}
	}
}

func TestCheckOriginRejectsEmbeddedHostInPathOrQuery(t *testing.T) {
	server := NewServer(Options{})
	request := httptest.NewRequest(http.MethodGet, "http://panel.example/ws", nil)
	request.Host = "panel.example"

	request.Header.Set("Origin", "http://evil.example/?next=http://panel.example")
	if server.checkOrigin(request) {
		t.Fatal("origin with embedded host in query must be rejected")
	}

	request.Header.Set("Origin", "http://panel.example")
	if !server.checkOrigin(request) {
		t.Fatal("same-origin request must be accepted")
	}

	request.Header.Set("Origin", "http://localhost:3000")
	if !server.checkOrigin(request) {
		t.Fatal("localhost development origin must be accepted")
	}
}

func TestBuildTerminalCreateFrameTicketTargetIsAuthoritative(t *testing.T) {
	ticket := &WSTicket{
		Terminal: &WSTerminalPreset{
			Username: "admin",
			OsUser:   "deploy",
			Shell:    "/bin/bash",
			Cols:     120,
			Rows:     40,
		},
	}
	raw := json.RawMessage(`{"os_user":"root","shell":"/bin/sh","cols":80,"rows":24}`)

	frame, cols, rows, reason := buildTerminalCreateFrame(raw, ticket)
	if reason != "" {
		t.Fatalf("unexpected reject reason: %s", reason)
	}
	create := frame.GetCreateSession()
	if create == nil {
		t.Fatal("expected CreateSession frame")
	}
	if create.OsUser != "deploy" || create.Shell != "/bin/bash" {
		t.Fatalf("ticket os_user/shell must remain authoritative: %+v", create)
	}
	if cols != 80 || rows != 24 {
		t.Fatalf("browser-provided size should be kept: cols=%d rows=%d", cols, rows)
	}

	fallback, _, _, reason := buildTerminalCreateFrame(
		json.RawMessage(`{}`),
		ticket,
	)
	if reason != "" {
		t.Fatalf("unexpected reject reason: %s", reason)
	}
	if fallback.GetCreateSession().Username != "admin" || fallback.GetCreateSession().OsUser != "deploy" || fallback.GetCreateSession().Shell != "/bin/bash" {
		t.Fatalf("ticket preset fields should be used when browser omits them: %+v", fallback.GetCreateSession())
	}
}

func TestBuildTerminalCreateFrameRejectsLegacySSHFields(t *testing.T) {
	for _, payload := range []string{
		`{"host":"10.0.0.5","port":22}`,
		`{"host":"127.0.0.1"}`,
		`{"port":22}`,
		`{"password_encrypted":"enc-secret"}`,
		`{"encrypted_password":"enc-secret"}`,
		`{"allow_pivot":true}`,
	} {
		if _, _, _, reason := buildTerminalCreateFrame(json.RawMessage(payload), &WSTicket{}); reason == "" {
			t.Fatalf("expected legacy SSH field rejection for payload %s", payload)
		}
	}
}

func TestTicketValidationAndHealthzAndLiveWS(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	nodeUUID := "11111111-1111-1111-1111-111111111111"
	otherUUID := "22222222-2222-2222-2222-222222222222"

	hub := telemetry.NewLiveHub()
	srv := NewServer(Options{
		GatewayID: "gw-ws-1",
		Redis:     rdb,
		LiveHub:   hub,
		Tunnels:   &stubTunnelResolver{},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// /healthz
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	// Expired ticket -> 401
	expTicket, _ := json.Marshal(WSTicket{Kind: "live", NodeUUID: nodeUUID, ExpiresAt: time.Now().Add(-time.Minute).Unix()})
	_ = rdb.Set(context.Background(), RedisKeyWSTicketPrefix+"t-exp", string(expTicket), time.Minute).Err()
	if _, r, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/live/"+nodeUUID+"/?ws_ticket=t-exp", nil); err == nil || r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired ticket, got err=%v resp=%v", err, r)
	}

	// Kind mismatch -> 403
	termTicket, _ := json.Marshal(WSTicket{Kind: "terminal", NodeUUID: nodeUUID, ExpiresAt: time.Now().Add(time.Minute).Unix()})
	_ = rdb.Set(context.Background(), RedisKeyWSTicketPrefix+"t-kind", string(termTicket), time.Minute).Err()
	if _, r, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/live/"+nodeUUID+"/?ws_ticket=t-kind", nil); err == nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for kind mismatch, got err=%v resp=%v", err, r)
	}

	// Node UUID mismatch -> 403
	wrongNodeTicket, _ := json.Marshal(WSTicket{Kind: "live", NodeUUID: otherUUID, ExpiresAt: time.Now().Add(time.Minute).Unix()})
	_ = rdb.Set(context.Background(), RedisKeyWSTicketPrefix+"t-node", string(wrongNodeTicket), time.Minute).Err()
	if _, r, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/live/"+nodeUUID+"/?ws_ticket=t-node", nil); err == nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for node mismatch, got err=%v resp=%v", err, r)
	}

	// Valid live ticket on canonical /ws/node/live/<uuid>/ using issued_at + expires_in
	_ = rdb.Set(context.Background(), telemetry.RedisKeyNodeUsagePrefix+nodeUUID, `{"cpu_usage":12}`, time.Minute).Err()
	liveTicket, _ := json.Marshal(WSTicket{Kind: "live", NodeUUID: nodeUUID, IssuedAt: time.Now().Unix(), ExpiresIn: 30})
	_ = rdb.Set(context.Background(), RedisKeyWSTicketPrefix+"t-live", string(liveTicket), time.Minute).Err()

	conn, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/live/"+nodeUUID+"/?ws_ticket=t-live", nil)
	if err != nil {
		t.Fatalf("live WS dial failed: %v", err)
	}
	defer conn.Close()

	// Ticket must be one-time consumed (GETDEL)
	if _, r, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/live/"+nodeUUID+"/?ws_ticket=t-live", nil); err == nil || r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when reusing consumed ticket, got err=%v resp=%v", err, r)
	}

	_, initMsg, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(initMsg), `"cpu_usage":12`) {
		t.Fatalf("expected initial NodeUsageData frame, got %q err=%v", string(initMsg), err)
	}

	hub.Publish(nodeUUID, []byte(`{"action":"node:update_usage_data","data":{"cpu_usage":34}}`))
	_, liveMsg, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(liveMsg), `"cpu_usage":34`) {
		t.Fatalf("expected LiveHub frame, got %q err=%v", string(liveMsg), err)
	}

	// Cross-gateway PubSub from gw-other
	_ = rdb.Publish(context.Background(), telemetry.RedisChannelLivePrefix+nodeUUID,
		`{"origin_gateway_id":"gw-other","frame":{"action":"node:update_usage_data","data":{"cpu_usage":56}}}`).Err()
	_, crossMsg, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(crossMsg), `"cpu_usage":56`) {
		t.Fatalf("expected cross-gateway PubSub frame, got %q err=%v", string(crossMsg), err)
	}
}

func TestTerminalWSFirstFrameHMACSignatureAndPresetFallbackAndCast(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	nodeUUID := "11111111-1111-1111-1111-111111111111"
	sessionUUID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	nodeSignKey := "node-secret-hmac-key-2026"

	termMock := &mockNodeTerminalServer{
		sessionID:   sessionUUID,
		requireSign: true,
		nodeSignKey: nodeSignKey,
	}
	lis := bufconn.Listen(1024 * 1024)
	grpcSrv := grpc.NewServer()
	nodev1.RegisterTerminalServiceServer(grpcSrv, termMock)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	revCC, err := grpc.NewClient("passthrough:///term",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer revCC.Close()

	recordDir := t.TempDir()
	srv := NewServer(Options{
		GatewayID:         "gw-ws-term",
		TerminalRecordDir: recordDir,
		Redis:             rdb,
		Tunnels:           &stubTunnelResolver{nodeUUID: nodeUUID, cc: revCC, sess: &tunnel.NodeSession{NodeUUID: nodeUUID}},
		Events:            events.NewPublisher(rdb, "gw-ws-term"),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ticketJSON, _ := json.Marshal(WSTicket{
		Kind:        "terminal",
		NodeUUID:    nodeUUID,
		UserID:      9,
		Username:    "alice",
		NodeSignKey: nodeSignKey,
		IssuedAt:    time.Now().Unix(),
		ExpiresIn:   30,
		Terminal: &WSTerminalPreset{
			Username: "deploy",
			OsUser:   "deploy",
			Shell:    "/bin/bash",
			Cols:     100,
			Rows:     30,
			CommandPolicy: WSTicketCommandPolicy{
				Enable:             true,
				DisableCommandList: "rm\\s+-rf\\s+/\nmkfs\\.",
			},
		},
	})
	_ = rdb.Set(context.Background(), RedisKeyWSTicketPrefix+"term-ok", string(ticketJSON), time.Minute).Err()

	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/terminal/"+nodeUUID+"/?ws_ticket=term-ok", nil)
	if err != nil {
		t.Fatalf("terminal WS dial failed: %v", err)
	}
	defer conn.Close()

	// 1. Browser sends minimal terminal:login -> falls back to ticket.Terminal preset + signs first frame
	if err := conn.WriteJSON(map[string]any{
		"action": "terminal:login",
		"data":   map[string]any{},
	}); err != nil {
		t.Fatal(err)
	}
	_, readyRaw, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(readyRaw), `"terminal:ready"`) {
		t.Fatalf("expected terminal:ready, got %q err=%v", string(readyRaw), err)
	}

	createdEvents, err := rdb.XRange(context.Background(), events.StreamGatewayEvents, "-", "+").Result()
	if err != nil {
		t.Fatal(err)
	}
	sawCreated := false
	for _, ev := range createdEvents {
		if ev.Values["event_type"] == "terminal.session_created" {
			if ev.Values["node_uuid"] != nodeUUID {
				t.Fatalf("created event node mismatch")
			}
			sawCreated = true
		}
	}
	if !sawCreated {
		t.Fatal("terminal creation audit must be published before ready")
	}
	activeCast, err := os.ReadFile(filepath.Join(recordDir, nodeUUID, sessionUUID+".cast"))
	if err != nil || !strings.Contains(string(activeCast), `"version":2`) {
		t.Fatal("active cast header missing before close")
	}

	termMock.mu.Lock()
	if !termMock.verifiedFirst {
		termMock.mu.Unlock()
		t.Fatal("expected Node TerminalServiceServer to verify HMAC-SHA512 signature on first frame")
	}
	if termMock.firstCreate == nil || termMock.firstCreate.Username != "deploy" || termMock.firstCreate.OsUser != "deploy" || termMock.firstCreate.Shell != "/bin/bash" || termMock.firstCreate.Cols != 100 || termMock.firstCreate.Rows != 30 {
		fc := termMock.firstCreate
		termMock.mu.Unlock()
		t.Fatalf("expected local PTY preset fallback in first frame, got %+v", fc)
	}
	termMock.mu.Unlock()

	// 2. Dangerous command from ticket.Terminal.CommandPolicy.DisableCommandList must be blocked locally
	if err := conn.WriteJSON(map[string]any{
		"action": "terminal:input",
		"data":   "rm -rf /\n",
	}); err != nil {
		t.Fatal(err)
	}
	_, blockedRaw, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(blockedRaw), "blocked by policy") {
		t.Fatalf("expected blocked policy message, got %q err=%v", string(blockedRaw), err)
	}

	// 3. Safe command reaches node and echoes back
	if err := conn.WriteJSON(map[string]any{
		"action": "terminal:input",
		"data":   "ls -la\n",
	}); err != nil {
		t.Fatal(err)
	}
	_, outRaw, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(outRaw), "ECHO:ls -la") {
		t.Fatalf("expected ECHO:ls -la output, got %q err=%v", string(outRaw), err)
	}

	// Bracketed paste remains byte-exact at the node and in the cast.
	pasteText := "\x1b[200~fixture-safe\r中文\x1b[201~"
	if err := conn.WriteJSON(map[string]any{"action": "terminal:input", "data": pasteText}); err != nil {
		t.Fatal(err)
	}
	_, pasteRaw, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(pasteRaw), "fixture-safe") {
		t.Fatalf("expected pasted echo, got %q err=%v", pasteRaw, err)
	}

	// 4. Resize
	if err := conn.WriteJSON(map[string]any{
		"action": "terminal:resize",
		"data":   map[string]any{"cols": 120, "rows": 40},
	}); err != nil {
		t.Fatal(err)
	}

	// 5. Close
	if err := conn.WriteJSON(map[string]any{"action": "terminal:close", "data": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)

	termMock.mu.Lock()
	sawPaste := false
	for _, cmd := range termMock.received {
		if cmd == pasteText {
			sawPaste = true
		}
		if strings.Contains(cmd, "rm -rf") {
			t.Fatalf("dangerous command leaked to node: %q", cmd)
		}
	}
	if !sawPaste {
		t.Fatal("bracketed paste bytes were changed or not forwarded")
	}
	if termMock.resizeCols != 120 || termMock.resizeRows != 40 {
		t.Fatalf("expected resize 120x40, got %dx%d", termMock.resizeCols, termMock.resizeRows)
	}
	termMock.mu.Unlock()

	// Verify asciinema v2 .cast file (width:100, height:30 from ticket preset)
	castPath := filepath.Join(recordDir, nodeUUID, sessionUUID+".cast")
	castBytes, err := os.ReadFile(castPath)
	if err != nil {
		t.Fatalf("expected .cast file at %s: %v", castPath, err)
	}
	castStr := string(castBytes)
	encodedPaste, _ := json.Marshal(pasteText)
	if !strings.Contains(castStr, string(encodedPaste)) {
		t.Fatal("bracketed paste original input missing from audit cast")
	}
	if !strings.Contains(castStr, `"version":2`) || !strings.Contains(castStr, `"width":100`) || !strings.Contains(castStr, `"ls -la\n"`) || !strings.Contains(castStr, `"ECHO:ls -la\n"`) {
		t.Fatalf("unexpected asciinema v2 .cast content:\n%s", castStr)
	}

	// Verify terminal.session_closed and terminal.command_blocked in sm:gateway:events
	evs, err := rdb.XRange(context.Background(), events.StreamGatewayEvents, "-", "+").Result()
	if err != nil {
		t.Fatal(err)
	}
	var sawBlocked, sawClosed bool
	for _, ev := range evs {
		if ev.Values["event_type"] == "terminal.command_blocked" {
			sawBlocked = true
		}
		if ev.Values["event_type"] == "terminal.session_closed" {
			sawClosed = true
		}
	}
	if !sawBlocked || !sawClosed {
		t.Fatalf("expected both terminal.command_blocked and terminal.session_closed events, got %+v", evs)
	}
}

func TestTerminalWSRejectsInvalidSignatureOnOpenSession(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	nodeUUID := "11111111-1111-1111-1111-111111111111"
	termMock := &mockNodeTerminalServer{
		sessionID:   "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		requireSign: true,
		nodeSignKey: "expected-node-key",
	}
	lis := bufconn.Listen(1024 * 1024)
	grpcSrv := grpc.NewServer()
	nodev1.RegisterTerminalServiceServer(grpcSrv, termMock)
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	revCC, err := grpc.NewClient("passthrough:///term-bad",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer revCC.Close()

	srv := NewServer(Options{
		GatewayID: "gw-ws-bad-sig",
		Redis:     rdb,
		Tunnels:   &stubTunnelResolver{nodeUUID: nodeUUID, cc: revCC, sess: &tunnel.NodeSession{NodeUUID: nodeUUID}},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Ticket missing node_sign_key -> Node rejects OpenSession with Unauthenticated
	ticketJSON, _ := json.Marshal(WSTicket{
		Kind:      "terminal",
		NodeUUID:  nodeUUID,
		IssuedAt:  time.Now().Unix(),
		ExpiresIn: 30,
	})
	_ = rdb.Set(context.Background(), RedisKeyWSTicketPrefix+"term-nosig", string(ticketJSON), time.Minute).Err()

	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/terminal/"+nodeUUID+"/?ws_ticket=term-nosig", nil)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]any{"action": "terminal:login", "data": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("expected WS stream to close when Node rejects unsigned OpenSession")
	}
}

func TestLiveWSPresenceOnlineOfflinePush(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	nodeUUID := "11111111-1111-1111-1111-111111111111"
	localHub := telemetry.NewLiveHub()
	srv := NewServer(Options{
		GatewayID: "gw-local",
		Redis:     rdb,
		LiveHub:   localHub,
		Tunnels:   &stubTunnelResolver{},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ticketJSON, _ := json.Marshal(WSTicket{
		Kind:      "live",
		NodeUUID:  nodeUUID,
		IssuedAt:  time.Now().Unix(),
		ExpiresIn: 30,
	})
	_ = rdb.Set(context.Background(), RedisKeyWSTicketPrefix+"live-pres", string(ticketJSON), time.Minute).Err()

	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws/node/live/"+nodeUUID+"/?ws_ticket=live-pres", nil)
	if err != nil {
		t.Fatalf("live WS dial failed: %v", err)
	}
	defer conn.Close()

	// 1. Local gateway presence online (via LiveHub + Redis envelope; self-origin Redis echo skipped)
	localHub.PublishPresence(context.Background(), rdb, "gw-local", nodeUUID, true)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, onRaw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("expected node:online frame, got err=%v", err)
	}
	var onFrame struct {
		Action string `json:"action"`
		Data   struct {
			NodeUUID   string `json:"node_uuid"`
			NodeOnline bool   `json:"node_online"`
		} `json:"data"`
	}
	if err := json.Unmarshal(onRaw, &onFrame); err != nil {
		t.Fatalf("unmarshal node:online failed: %v", err)
	}
	if onFrame.Action != "node:online" || onFrame.Data.NodeUUID != nodeUUID || !onFrame.Data.NodeOnline {
		t.Fatalf("unexpected node:online frame: %s", string(onRaw))
	}

	// 2. Cross-gateway presence offline (from remote gateway via sm:gw:live:<uuid>)
	var nilHub *telemetry.LiveHub
	nilHub.PublishPresence(context.Background(), rdb, "gw-remote", nodeUUID, false)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, offRaw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("expected node:offline frame, got err=%v", err)
	}
	var offFrame struct {
		Action string `json:"action"`
		Data   struct {
			NodeUUID   string `json:"node_uuid"`
			NodeOnline bool   `json:"node_online"`
		} `json:"data"`
	}
	if err := json.Unmarshal(offRaw, &offFrame); err != nil {
		t.Fatalf("unmarshal node:offline failed: %v", err)
	}
	if offFrame.Action != "node:offline" || offFrame.Data.NodeUUID != nodeUUID || offFrame.Data.NodeOnline {
		t.Fatalf("unexpected node:offline frame: %s", string(offRaw))
	}

	// CAS usage is Redis-only, including the publishing gateway itself.
	payload := `{"origin_gateway_id":"gw-local","redis_only":true,"frame":{"action":"node:update_usage_data","data":{"cpu_usage":42}}}`
	if err := rdb.Publish(context.Background(), telemetry.RedisChannelLivePrefix+nodeUUID, payload).Err(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, usageRaw, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(usageRaw), `"cpu_usage":42`) {
		t.Fatalf("local Redis-only frame not delivered: %s %v", usageRaw, err)
	}

	// 3. Ensure no duplicate frame was queued from gw-local self-echo
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
	if _, extraRaw, err := conn.ReadMessage(); err == nil {
		t.Fatalf("unexpected duplicate frame received: %s", string(extraRaw))
	}
}

func TestCommandGuardBracketedPastePreservesAnchoredPolicy(t *testing.T) {
	for _, tt := range []struct {
		name    string
		parts   []string
		blockAt int
	}{
		{"ordinary", []string{"fixture-denied sample"}, 0},
		{"bracketed", []string{"\x1b[200~fixture-denied sample\x1b[201~"}, 0},
		{"multiple CRLF lines", []string{"\x1b[200~allowed-fixture\r\nfixture-denied sample\r\nallowed-fixture\x1b[201~"}, 0},
		{"standalone delimiters", []string{"\x1b[200~", "fixture-", "denied sample", "\x1b[201~"}, 2},
		{"split delimiter", []string{"\x1b[20", "0~fixture-", "denied sample\x1b[20", "1~"}, 2},
		{"safe paste", []string{"\x1b[200~allowed-fixture\r\n中文\x1b[201~"}, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			guard := compileCommandGuard(&WSTicket{ForbiddenCommands: []string{`^fixture-denied(?: |$)`}})
			for i, part := range tt.parts {
				blocked, _ := guard.Check(part)
				if blocked != (i == tt.blockAt) {
					t.Fatalf("part %d blocked=%v want=%v", i, blocked, i == tt.blockAt)
				}
			}
			if tt.blockAt < 0 && strings.Contains(guard.lineBuf, "\x1b[20") {
				t.Fatalf("bracket delimiters polluted policy buffer")
			}
		})
	}
}
