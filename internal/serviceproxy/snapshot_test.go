package serviceproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSnapshotPaginationGapBlockTombstoneAndOutageModes(t *testing.T) {
	var ackedRevision atomic.Uint64
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gwID := r.Header.Get("X-Tenon-Gateway-Id")
		bootID := r.Header.Get("X-Tenon-Gateway-Boot-Id")
		secret := r.Header.Get("X-Tenon-Gateway-Secret")
		if gwID != "gateway-a" || bootID == "" || secret != "sec-123" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/plugins/gateway/internal/snapshot":
			page := r.URL.Query().Get("page")
			if page == "1" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status": 1,
					"data": SnapshotPayload{
						SnapshotID: "snap-1",
						Revision:   81,
						Page:       1,
						PageSize:   1,
						TotalPages: 2,
						HasMore:    true,
						Policies: []PolicyEntry{{
							ID:            "pol-1",
							OwnerPluginID: "test_plugin",
							Service:       "preview",
							Version:       1,
							Enabled:       true,
							OutageMode:    OutageModeGrace,
							GraceSeconds:  60,
						}},
						Endpoints: []EndpointEntry{{
							ID:             "ep-1",
							PolicyID:       "pol-1",
							OwnerPluginID:  "test_plugin",
							Service:        "preview",
							Transport:      "direct",
							Generation:     1,
							TargetHost:     "127.0.0.1",
							TargetPort:     18080,
							ReadinessState: "ready",
						}},
						Routes: []RouteEntry{{
							ID:                 "rt-1",
							PolicyID:           "pol-1",
							PolicyVersion:      1,
							OwnerPluginID:      "test_plugin",
							Service:            "preview",
							HostAscii:          "rt1.apps.example.test",
							EndpointID:         "ep-1",
							EndpointGeneration: 1,
							ResourceID:         "r42",
							PathPrefix:         "/",
							Access:             "login",
							Protocols:          []string{"http"},
							Version:            1,
							State:              "active",
							Revision:           81,
						}},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": 1,
				"data": SnapshotPayload{
					SnapshotID: "snap-1",
					Revision:   81,
					Page:       2,
					PageSize:   1,
					TotalPages: 2,
					HasMore:    false,
					Routes: []RouteEntry{{
						ID:                 "rt-2",
						PolicyID:           "pol-1",
						PolicyVersion:      1,
						OwnerPluginID:      "test_plugin",
						Service:            "preview",
						HostAscii:          "rt2.apps.example.test",
						EndpointID:         "ep-1",
						EndpointGeneration: 1,
						ResourceID:         "r43",
						PathPrefix:         "/",
						Access:             "login",
						Protocols:          []string{"http"},
						Version:            1,
						State:              "active",
						Revision:           81,
					}},
				},
			})
		case "/api/plugins/gateway/internal/ack":
			var body struct {
				AppliedRevision uint64 `json:"applied_revision"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			ackedRevision.Store(body.AppliedRevision)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 1, "data": map[string]any{"ok": true}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer panel.Close()

	streams := NewStreamRegistry(StreamLimits{})
	store := NewStateStore("gateway-a", panel.URL, "sec-123", streams, nil, panel.Client(), 5*time.Second)

	// Unready before initial snapshot load
	if store.Health().Ready {
		t.Fatal("new store must not report ready before LoadSnapshot")
	}

	if err := store.LoadSnapshot(context.Background()); err != nil {
		t.Fatalf("LoadSnapshot failed: %v", err)
	}
	if !store.Health().Ready || store.Current().Revision != 81 || ackedRevision.Load() != 81 {
		t.Fatalf("unexpected post-snapshot state: rev=%d ack=%d", store.Current().Revision, ackedRevision.Load())
	}
	if len(store.Current().Routes) != 2 {
		t.Fatalf("expected 2 routes across paginated snapshot, got %d", len(store.Current().Routes))
	}

	// Register an active stream on rt-1, then apply R08 sequence:
	// 82 revokes rt-1 -> duplicate 81 -> out-of-order 84 (skipping 83)
	cancelledRt1 := false
	h, err := streams.Register(StreamRegistration{
		RouteID:      "rt-1",
		RouteVersion: 1,
		PolicyID:     "pol-1",
		EndpointID:   "ep-1",
		Cancel:       func() { cancelledRt1 = true },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Release()

	err = store.ApplyBatch([]ChangeRecord{
		{
			Revision:      82,
			Kind:          "route_revoked",
			ObjectID:      "rt-1",
			ObjectVersion: 1,
			Payload:       map[string]any{"route_id": "rt-1", "version": float64(1)},
		},
		// Duplicate 81 delivered late: MUST NOT revive rt-1 tombstone!
		{
			Revision:      81,
			Kind:          "route_upserted",
			ObjectID:      "rt-1",
			ObjectVersion: 1,
			Payload: map[string]any{
				"route": map[string]any{
					"id":                  "rt-1",
					"policy_id":           "pol-1",
					"policy_version":      1,
					"host_ascii":          "rt1.apps.example.test",
					"endpoint_id":         "ep-1",
					"endpoint_generation": 1,
					"path_prefix":         "/",
					"version":             1,
					"state":               "active",
				},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("ApplyBatch 82 + dup 81 failed: %v", err)
	}
	if !cancelledRt1 {
		t.Fatal("expected active stream on rt-1 to be cancelled upon revision 82 revocation")
	}
	if _, exists := store.Current().Routes["rt-1"]; exists {
		t.Fatal("tombstoned rt-1 must NOT be revived by duplicate revision 81")
	}

	// Skipping revision 83 and delivering 84 for rt-2 must trigger ErrRevisionGap and mark rt-2 gap-blocked.
	gapErr := store.ApplyBatch([]ChangeRecord{{
		Revision:      84,
		Kind:          "route_upserted",
		ObjectID:      "rt-2",
		ObjectVersion: 2,
		Payload:       map[string]any{"route_id": "rt-2"},
	}}, nil)
	if !errors.Is(gapErr, ErrRevisionGap) {
		t.Fatalf("expected ErrRevisionGap on 82->84 jump, got %v", gapErr)
	}
	matchRt2, err := store.Current().Matcher.Match("rt2.apps.example.test", "/index.html", "")
	if err != nil || !matchRt2.IsGapBlock {
		t.Fatalf("expected rt-2 to be marked gap-blocked until resync, got match=%+v err=%v", matchRt2, err)
	}
}

func TestOutageModesDenyGraceVsShortLeaseAndRestartNoReset(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	// R07/R10: last sync at t0, outage starts at t0+5s, grace=60s (t0+60s), but route lease expires at t0+25s!
	// Access MUST terminate at t0+25s, NOT t0+60s.
	leaseExp := t0.Add(25 * time.Second)
	ep := &EndpointEntry{ID: "ep-1", Generation: 1}
	rt := &RouteEntry{ID: "rt-1", State: "active", Version: 1, ExpiresAt: &leaseExp}

	gracePolicy := &PolicyEntry{ID: "pol-grace", Enabled: true, OutageMode: OutageModeGrace, GraceSeconds: 60}
	outageHealth := SyncHealth{Ready: true, InOutage: true, LastHealthySyncAt: t0}

	if dec := CanServe(t0.Add(20*time.Second), rt, gracePolicy, ep, nil, outageHealth); !dec.Allowed {
		t.Fatalf("expected grace mode allowed at t0+20s (< 25s lease), got %+v", dec)
	}
	if dec := CanServe(t0.Add(25*time.Second), rt, gracePolicy, ep, nil, outageHealth); dec.Allowed {
		t.Fatalf("expected 25s lease to cut off before 60s grace at t0+25s, got %+v", dec)
	}

	// Deny mode terminates immediately upon outage at t0+5s.
	denyPolicy := &PolicyEntry{ID: "pol-deny", Enabled: true, OutageMode: OutageModeDeny}
	if dec := CanServe(t0.Add(5*time.Second), rt, denyPolicy, ep, nil, outageHealth); dec.Allowed {
		t.Fatalf("expected deny mode to block immediately on outage, got %+v", dec)
	}

	// until_expiry requires at least one finite deadline; indefinite route without session expiry is rejected.
	untilPolicy := &PolicyEntry{ID: "pol-until", Enabled: true, OutageMode: OutageModeUntilExpiry}
	indefiniteRt := &RouteEntry{ID: "rt-inf", State: "active", Version: 1, ExpiresAt: nil}
	if dec := CanServe(t0.Add(5*time.Second), indefiniteRt, untilPolicy, ep, nil, outageHealth); dec.Allowed {
		t.Fatalf("expected until_expiry without finite deadline to deny during outage, got %+v", dec)
	}
	if dec := CanServe(t0.Add(24*time.Second), rt, untilPolicy, ep, nil, outageHealth); !dec.Allowed {
		t.Fatalf("expected until_expiry with 25s finite lease allowed at t0+24s, got %+v", dec)
	}

	// Restarted replica without fresh sync (Ready=false) ALWAYS denies instead of resetting deadline.
	restartedHealth := SyncHealth{Ready: false, InOutage: true}
	if dec := CanServe(t0.Add(10*time.Second), rt, gracePolicy, ep, nil, restartedHealth); dec.Allowed {
		t.Fatal("restarted unready replica must always deny")
	}
}

func TestOutageClosesActiveDenyAndHonorsEarliestDeadlines(t *testing.T) {
	streams := NewStreamRegistry(StreamLimits{})
	state := NewStateStore("a", "", "", streams, nil, nil, time.Second)
	now := time.Now()
	short := now.Add(150 * time.Millisecond)
	policies := []PolicyEntry{
		{ID: "deny", Version: 1, Enabled: true, OutageMode: OutageModeDeny},
		{ID: "grace", Version: 1, Enabled: true, OutageMode: OutageModeGrace, GraceSeconds: 1},
		{ID: "until", Version: 1, Enabled: true, OutageMode: OutageModeUntilExpiry},
	}
	var routes []RouteEntry
	var endpoints []EndpointEntry
	for _, pol := range policies {
		ep := EndpointEntry{ID: "ep-" + pol.ID, PolicyID: pol.ID, Generation: 1, ReadinessState: "ready"}
		rt := RouteEntry{ID: "route-" + pol.ID, PolicyID: pol.ID, PolicyVersion: 1, EndpointID: ep.ID, EndpointGeneration: 1, Version: 1, State: "active", Access: "resource"}
		if pol.ID == "until" {
			rt.ExpiresAt = &short
		}
		routes = append(routes, rt)
		endpoints = append(endpoints, ep)
	}
	state.InstallSnapshot(SnapshotPayload{Policies: policies, Routes: routes, Endpoints: endpoints}, now.Add(-500*time.Millisecond))
	contexts := make(map[string]context.Context)
	for _, rt := range routes {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		contexts[rt.PolicyID] = ctx
		h, err := streams.Register(StreamRegistration{RouteID: rt.ID, RouteVersion: 1, PolicyID: rt.PolicyID, PolicyVersion: 1, EndpointID: rt.EndpointID, EndpointGeneration: 1,
			SubjectKey: "user:1", UserGrantEpoch: 1, WildcardGrantEpoch: 1, Cancel: cancel, SessionExpiresAt: now.Add(2 * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Release()
	}
	state.MarkOutage()
	if contexts["deny"].Err() == nil {
		t.Fatal("existing deny stream remained open")
	}
	if contexts["grace"].Err() != nil || contexts["until"].Err() != nil {
		t.Fatal("bounded stream closed too early")
	}
	select {
	case <-contexts["until"].Done():
	case <-time.After(700 * time.Millisecond):
		t.Fatal("finite lease did not close existing stream")
	}
	// Repeated outage detection must not reset the 1-second grace clock.
	state.MarkOutage()
	select {
	case <-contexts["grace"].Done():
	case <-time.After(700 * time.Millisecond):
		t.Fatal("existing grace stream exceeded deadline")
	}
	state.MarkHealthy(time.Now())
}
