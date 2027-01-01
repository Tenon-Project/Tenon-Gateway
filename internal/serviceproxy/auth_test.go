package serviceproxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func setupAuthTestServer(t *testing.T) (*miniredis.Miniredis, *redis.Client, *StateStore, *StreamRegistry, *Server, *atomic.Int32) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	t.Cleanup(upstream.Close)

	u, _ := url.Parse(upstream.URL)
	_, portStr, _ := strings.Cut(u.Host, ":")
	var port int
	for i := 0; i < len(portStr); i++ {
		port = port*10 + int(portStr[i]-'0')
	}

	streams := NewStreamRegistry(StreamLimits{})
	store := NewStateStore("gw-a", "http://panel.internal", "sec", streams, rdb, nil, 5*time.Second)
	exp := time.Now().UTC().Add(10 * time.Minute)
	store.InstallSnapshot(SnapshotPayload{
		Revision: 10,
		Policies: []PolicyEntry{{
			ID:            "pol-1",
			OwnerPluginID: "test_plugin",
			Service:       "preview",
			Version:       1,
			Enabled:       true,
			OutageMode:    OutageModeDeny,
			TargetRules: []TargetRule{{
				Binding:      "direct_b",
				Transport:    "direct",
				ProofKind:    "grant",
				AllowedCIDRs: []string{"127.0.0.1/32"},
				Ports:        []any{port},
				Scheme:       "http",
			}},
		}},
		Endpoints: []EndpointEntry{{
			ID:             "ep-1",
			PolicyID:       "pol-1",
			OwnerPluginID:  "test_plugin",
			Service:        "preview",
			BindingName:    "direct_b",
			Transport:      "direct",
			Generation:     1,
			Scheme:         "http",
			TargetHost:     "127.0.0.1",
			TargetPort:     port,
			ReadinessState: "ready",
			ExpiresAt:      &exp,
		}},
		Routes: []RouteEntry{{
			ID:                 "rt-9",
			PolicyID:           "pol-1",
			PolicyVersion:      1,
			OwnerPluginID:      "test_plugin",
			Service:            "preview",
			HostAscii:          "rt9.apps.example.test",
			EndpointID:         "ep-1",
			EndpointGeneration: 1,
			ResourceID:         "r42",
			PathPrefix:         "/",
			Access:             "resource",
			Protocols:          []string{"http", "websocket"},
			Version:            1,
			ExpiresAt:          &exp,
			State:              "active",
			Revision:           10,
		}},
	}, time.Now().UTC())

	auth := NewAuthManager(AuthOptions{
		PanelPublicURL: "https://panel.example.test",
		Redis:          rdb,
	})
	srv := NewServer(ServerOptions{
		GatewayID: "gw-a",
		State:     store,
		Auth:      auth,
		Streams:   streams,
		Direct:    NewDirectTransport(DirectTransportOptions{}),
	})
	return mr, rdb, store, streams, srv, &upstreamHits
}

func TestNavigation303NonNav401ConcurrentRedeemAndTargetedGrantRevocation(t *testing.T) {
	_, rdb, store, streams, srv, upstreamHits := setupAuthTestServer(t)
	ctx := context.Background()

	// 1. Non-navigation XHR, POST write, and WebSocket without session MUST return 401 (never 303 redirect!)
	xhrReq := httptest.NewRequest(http.MethodGet, "https://rt9.apps.example.test/api/items", nil)
	xhrReq.Header.Set("Accept", "application/json")
	xhrRec := httptest.NewRecorder()
	srv.ServeHTTP(xhrRec, xhrReq)
	if xhrRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated JSON XHR, got %d", xhrRec.Code)
	}

	postReq := httptest.NewRequest(http.MethodPost, "https://rt9.apps.example.test/files/a", strings.NewReader("x=1"))
	postReq.Header.Set("Accept", "text/html")
	postRec := httptest.NewRecorder()
	srv.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated POST write, got %d", postRec.Code)
	}

	// 2. HTML GET navigation creates intent + Secure/HttpOnly/SameSite=None bind cookie and returns 303 with ONLY intent_id
	navReq := httptest.NewRequest(http.MethodGet, "https://rt9.apps.example.test/files/a?tab=1", nil)
	navReq.Header.Set("Accept", "text/html")
	navReq.Header.Set("Sec-Fetch-Mode", "navigate")
	navRec := httptest.NewRecorder()
	srv.ServeHTTP(navRec, navReq)
	if navRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other for HTML navigation, got %d", navRec.Code)
	}
	loc := navRec.Header().Get("Location")
	locURL, err := url.Parse(loc)
	if err != nil || locURL.Host != "panel.example.test" || locURL.Path != "/gateway/access" {
		t.Fatalf("unexpected 303 redirect location: %q", loc)
	}
	if len(locURL.Query()) != 1 || locURL.Query().Get("intent_id") == "" {
		t.Fatalf("redirect URL must contain ONLY intent_id, got %q", loc)
	}
	intentID := locURL.Query().Get("intent_id")

	var bindCookie *http.Cookie
	for _, c := range navRec.Result().Cookies() {
		if c.Name == BindCookieName {
			bindCookie = c
		}
	}
	if bindCookie == nil || !bindCookie.HttpOnly || !bindCookie.Secure || bindCookie.SameSite != http.SameSiteNoneMode {
		t.Fatalf("expected Secure+HttpOnly+SameSite=None bind cookie, got %+v", bindCookie)
	}
	if upstreamHits.Load() != 0 {
		t.Fatal("upstream must receive zero requests before authentication succeeds")
	}

	// Mint matching ticket in Redis as Panel's issue_ticket does
	rawIntent, err := rdb.Get(ctx, RedisKeyIntentPrefix+intentID).Result()
	if err != nil {
		t.Fatalf("intent missing in Redis: %v", err)
	}
	var intentRec IntentRecord
	_ = json.Unmarshal([]byte(rawIntent), &intentRec)

	nowMs := time.Now().UTC().UnixMilli()
	ticketPlain := "one-time-ticket-secret-value-42"
	ticketRec := TicketRecord{
		IntentID:           intentID,
		UserID:             42,
		Username:           "alice",
		OwnerPluginID:      "test_plugin",
		Service:            "preview",
		ResourceID:         "r42",
		RouteID:            "rt-9",
		RouteVersion:       1,
		PolicyID:           "pol-1",
		PolicyVersion:      1,
		EndpointID:         "ep-1",
		EndpointGeneration: 1,
		UserGrantEpoch:     1,
		WildcardGrantEpoch: 1,
		HostAscii:          "rt9.apps.example.test",
		PathPrefix:         "/",
		ReturnPath:         intentRec.ReturnPath,
		BrowserBindHash:    intentRec.BrowserBindHash,
		SessionExpiresAtMs: nowMs + 600_000,
		ExpiresAtMs:        nowMs + 30_000,
	}
	tBytes, _ := json.Marshal(ticketRec)
	_ = rdb.Set(ctx, RedisKeyTicketPrefix+sha256Hex(ticketPlain), tBytes, 30*time.Second).Err()

	// 3. Forged cross-origin exchange MUST fail with 403 WITHOUT consuming the legitimate ticket!
	evilForm := url.Values{"ticket": {ticketPlain}, "intent_id": {intentID}}.Encode()
	evilReq := httptest.NewRequest(http.MethodPost, "https://rt9.apps.example.test/_gateway/exchange", strings.NewReader(evilForm))
	evilReq.Header.Set("Origin", "https://evil.attacker.test")
	evilReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	evilReq.AddCookie(bindCookie)
	evilRec := httptest.NewRecorder()
	srv.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin on exchange, got %d", evilRec.Code)
	}

	// 4. R06: 10 concurrent POST redemptions of the same one-time ticket -> AT MOST ONE succeeds (303)!
	var wg sync.WaitGroup
	var successCount atomic.Int32
	var sessionCookie *http.Cookie
	var cookieMu sync.Mutex

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			form := url.Values{"ticket": {ticketPlain}, "intent_id": {intentID}}.Encode()
			req := httptest.NewRequest(http.MethodPost, "https://rt9.apps.example.test/_gateway/exchange", strings.NewReader(form))
			req.Header.Set("Origin", "https://panel.example.test")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(bindCookie)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code == http.StatusSeeOther {
				successCount.Add(1)
				for _, c := range rec.Result().Cookies() {
					if strings.HasPrefix(c.Name, SessionCookiePrefix) {
						cookieMu.Lock()
						sessionCookie = c
						cookieMu.Unlock()
					}
				}
			} else if rec.Code != http.StatusUnauthorized {
				t.Errorf("unexpected concurrent redeem status: %d", rec.Code)
			}
		}()
	}
	wg.Wait()

	if successCount.Load() != 1 || sessionCookie == nil {
		t.Fatalf("expected exactly 1 concurrent ticket redemption to succeed, got %d cookie=%v", successCount.Load(), sessionCookie)
	}
	if sessionCookie.Domain != "" || !sessionCookie.HttpOnly || !sessionCookie.Secure {
		t.Fatalf("session cookie must be host-only (no Domain), HttpOnly, and Secure: %+v", sessionCookie)
	}

	// 5. Authenticated access succeeds and reaches upstream
	authedReq := httptest.NewRequest(http.MethodGet, "https://rt9.apps.example.test/files/a?tab=1", nil)
	authedReq.AddCookie(sessionCookie)
	authedRec := httptest.NewRecorder()
	srv.ServeHTTP(authedRec, authedReq)
	if authedRec.Code != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("expected 200 OK from upstream, got %d body=%s", authedRec.Code, authedRec.Body.String())
	}

	// 6. R04/R06: Active stream for user:42 and active stream for user:99; revoking user:42 cancels ONLY user:42!
	aliceCancelled := false
	bobCancelled := false
	hAlice, _ := streams.Register(StreamRegistration{
		RouteID:            "rt-9",
		RouteVersion:       1,
		PolicyID:           "pol-1",
		ResourceID:         "r42",
		SubjectKey:         "user:42",
		UserGrantEpoch:     1,
		WildcardGrantEpoch: 1,
		Cancel:             func() { aliceCancelled = true },
	})
	defer hAlice.Release()
	hBob, _ := streams.Register(StreamRegistration{
		RouteID:            "rt-9",
		RouteVersion:       1,
		PolicyID:           "pol-1",
		ResourceID:         "r42",
		SubjectKey:         "user:99",
		UserGrantEpoch:     1,
		WildcardGrantEpoch: 1,
		Cancel:             func() { bobCancelled = true },
	})
	defer hBob.Release()

	if err := store.ApplyBatch([]ChangeRecord{{
		Revision:      11,
		Kind:          "grant_revoked",
		ObjectID:      "pol-1",
		ObjectVersion: 2,
		Payload: map[string]any{
			"grant_epoch": map[string]any{
				"policy_id":   "pol-1",
				"resource_id": "r42",
				"subject_key": "user:42",
				"epoch":       2,
			},
		},
	}}, nil); err != nil {
		t.Fatal(err)
	}

	if !aliceCancelled || bobCancelled {
		t.Fatalf("expected ONLY user:42 stream cancelled (alice=%v, bob=%v)", aliceCancelled, bobCancelled)
	}

	// Subsequent request with Alice's old session cookie is denied before hitting upstream
	afterRevokeReq := httptest.NewRequest(http.MethodGet, "https://rt9.apps.example.test/api/data", nil)
	afterRevokeReq.Header.Set("Accept", "application/json")
	afterRevokeReq.AddCookie(sessionCookie)
	afterRevokeRec := httptest.NewRecorder()
	srv.ServeHTTP(afterRevokeRec, afterRevokeReq)
	if afterRevokeRec.Code != http.StatusUnauthorized || upstreamHits.Load() != 1 {
		t.Fatalf("expected 401 after grant revocation with zero new upstream hits, got code=%d hits=%d", afterRevokeRec.Code, upstreamHits.Load())
	}
}
