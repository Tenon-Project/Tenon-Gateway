package serviceproxy

import (
	"errors"
	"testing"
)

func TestMatcherNormalizationSegmentPrefixAndReservedExchange(t *testing.T) {
	policies := map[string]*PolicyEntry{
		"pol-1": {ID: "pol-1", Enabled: true, Version: 1},
	}
	endpoints := map[string]*EndpointEntry{
		"ep-1": {ID: "ep-1", Generation: 1, Transport: "direct"},
	}
	routes := map[string]*RouteEntry{
		"rt-app": {
			ID:         "rt-app",
			PolicyID:   "pol-1",
			EndpointID: "ep-1",
			HostAscii:  "panel.example.test",
			PathPrefix: "/app",
			State:      "active",
			Version:    1,
		},
		"rt-app-sub": {
			ID:         "rt-app-sub",
			PolicyID:   "pol-1",
			EndpointID: "ep-1",
			HostAscii:  "panel.example.test",
			PathPrefix: "/app/admin",
			State:      "active",
			Version:    1,
		},
		"rt-sub": {
			ID:         "rt-sub",
			PolicyID:   "pol-1",
			EndpointID: "ep-1",
			HostAscii:  "rt9.apps.example.test",
			PathPrefix: "/",
			State:      "active",
			Version:    1,
		},
	}
	m := NewMatcher(routes, policies, endpoints, nil)

	// Case-insensitive host + port + trailing dot normalization & longest prefix match
	res, err := m.Match("PANEL.Example.Test.:9443", "/app/admin/users", "page=2")
	if err != nil || res.Route.ID != "rt-app-sub" || res.RelativeURI != "/users?page=2" || res.IsExchange {
		t.Fatalf("unexpected longest-prefix match: %+v err=%v", res, err)
	}

	// Segment boundary check: /app MUST NOT match /apple!
	if _, err := m.Match("panel.example.test", "/apple", ""); !errors.Is(err, ErrRouteNotFound) {
		t.Fatalf("expected /apple not to match /app prefix, got err=%v", err)
	}

	// Reserved exchange paths on both path-prefix and subdomain routes
	exPathRes, err := m.Match("panel.example.test", "/app/_gateway/exchange", "")
	if err != nil || !exPathRes.IsExchange || exPathRes.Route.ID != "rt-app" {
		t.Fatalf("expected reserved exchange match on /app/_gateway/exchange, got %+v err=%v", exPathRes, err)
	}
	exSubRes, err := m.Match("rt9.apps.example.test", "/_gateway/exchange", "")
	if err != nil || !exSubRes.IsExchange || exSubRes.Route.ID != "rt-sub" {
		t.Fatalf("expected reserved exchange match on /_gateway/exchange, got %+v err=%v", exSubRes, err)
	}

	// Ambiguous paths, encoded slashes, backslashes, double slashes, and dot segments MUST be rejected
	badPaths := []string{
		"/app/../secret",
		"/app/./file",
		"/app//double",
		"/app/%2f..%2fadmin",
		"/app/%5cwindows",
		"/app/\\backslash",
	}
	for _, bp := range badPaths {
		if _, err := m.Match("panel.example.test", bp, ""); !errors.Is(err, ErrAmbiguousPath) {
			t.Fatalf("expected ErrAmbiguousPath for %q, got %v", bp, err)
		}
	}

	// Unknown host rejected
	if _, err := m.Match("unknown.example.test", "/app", ""); !errors.Is(err, ErrRouteNotFound) {
		t.Fatalf("expected ErrRouteNotFound for unknown host, got %v", err)
	}
}
