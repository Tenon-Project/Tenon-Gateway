package pipbridge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tenon/gateway/internal/pipproxy"
)

// panelStub 模拟 Panel 内部桥三端点的最小行为。
type panelStub struct {
	secret    string
	responses map[string]map[string]any // path -> 固定 data
	statuses  map[string]int            // path -> 覆盖状态码
	seenAuths map[string][]string       // path -> 收到的 authorization
	bodies    []string                  // 已解析请求体（校验字段形态）
}

func newPanelStub(secret string) *panelStub {
	return &panelStub{
		secret:    secret,
		responses: map[string]map[string]any{},
		statuses:  map[string]int{},
		seenAuths: map[string][]string{},
	}
}

func (p *panelStub) handler() http.Handler {
	mux := http.NewServeMux()
	handle := func(path string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Tenon-Gateway-Secret") != p.secret {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			p.bodies = append(p.bodies, string(body))
			var payload struct {
				Authorization string `json:"authorization"`
				CanonicalName string `json:"canonical_name"`
				OpaqueID      string `json:"opaque_id"`
			}
			_ = json.Unmarshal(body, &payload)
			p.seenAuths[path] = append(p.seenAuths[path], payload.Authorization)
			if status, ok := p.statuses[path]; ok {
				if status != 200 {
					http.Error(w, "error", status)
					return
				}
			}
			data := p.responses[path]
			if data == nil {
				http.Error(w, "error", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 1, "data": data})
		}
	}
	mux.HandleFunc("/api/package-proxy/internal/authorize", handle("/api/package-proxy/internal/authorize"))
	mux.HandleFunc("/api/package-proxy/internal/project-files", handle("/api/package-proxy/internal/project-files"))
	mux.HandleFunc("/api/package-proxy/internal/resolve-file", handle("/api/package-proxy/internal/resolve-file"))
	return mux
}

func newBridge(t *testing.T, panel *panelStub) *Bridge {
	t.Helper()
	ts := httptest.NewServer(panel.handler())
	t.Cleanup(ts.Close)
	return NewBridge(Config{
		PanelURL: ts.URL,
		Secret:   panel.secret,
		Client:   ts.Client(),
	})
}

func TestAuthorizeSessionMapsPolicy(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.responses["/api/package-proxy/internal/authorize"] = map[string]any{
		"session_id": "sess-1",
		"group_id":   "g1",
		"projects":   []string{"numpy", "requests"},
	}
	bridge := newBridge(t, panel)

	policy, err := bridge.AuthorizeSession(context.Background(), "Bearer tok")
	if err != nil {
		t.Fatalf("AuthorizeSession() error = %v", err)
	}
	if policy.SessionID != "sess-1" || policy.GroupID != "g1" {
		t.Fatalf("unexpected policy %+v", policy)
	}
	if len(policy.ProjectList) != 2 || policy.ProjectList[0] != "numpy" {
		t.Fatalf("unexpected project list %v", policy.ProjectList)
	}
}

func TestMissingAuthorizationNeverCallsPanel(t *testing.T) {
	panel := newPanelStub("test")
	b := newBridge(t, panel)
	if _, err := b.AuthorizeSession(context.Background(), " "); err != pipproxy.ErrUnauthorized {
		t.Fatalf("empty authorization: %v", err)
	}
	if _, err := b.Resolve(context.Background(), "", "opaque"); err != pipproxy.ErrUnauthorized {
		t.Fatalf("empty file authorization: %v", err)
	}
	if len(panel.bodies) != 0 {
		t.Fatal("anonymous request forwarded")
	}
}

func TestAuthorizeSessionRejectsUnauthorized(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.statuses["/api/package-proxy/internal/authorize"] = 401
	bridge := newBridge(t, panel)

	if _, err := bridge.AuthorizeSession(context.Background(), "Bearer bad"); err == nil {
		t.Fatal("AuthorizeSession() should fail on 401")
	}
}

func TestAuthorizeSessionRejectsForbidden(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.statuses["/api/package-proxy/internal/authorize"] = 403
	bridge := newBridge(t, panel)

	if _, err := bridge.AuthorizeSession(context.Background(), "Bearer tok"); err == nil {
		t.Fatal("AuthorizeSession() should fail on 403")
	}
}

func TestAuthorizeSessionTimeoutFailsClosed(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.responses["/api/package-proxy/internal/authorize"] = map[string]any{"session_id": "s", "group_id": "g", "projects": []string{}}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)
	bridge := NewBridge(Config{PanelURL: ts.URL, Secret: "s3cret", Client: ts.Client(), Timeout: 200 * time.Millisecond})

	if _, err := bridge.AuthorizeSession(context.Background(), "Bearer tok"); err == nil {
		t.Fatal("AuthorizeSession() should fail on timeout")
	}
}

func TestProjectFilesReturnsEntries(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.responses["/api/package-proxy/internal/project-files"] = map[string]any{
		"files": []map[string]any{
			{
				"filename":        "demo-1.0-py3-none-any.whl",
				"hashes":          map[string]any{"sha256": "ab" + strings.Repeat("0", 62)},
				"requires_python": ">=3.9",
				"yanked":          false,
				"yanked_reason":   "",
			},
		},
	}
	bridge := newBridge(t, panel)

	entries, err := bridge.ProjectFiles(context.Background(), "Bearer tok", "demo")
	if err != nil {
		t.Fatalf("ProjectFiles() error = %v", err)
	}
	if len(entries) != 1 || entries[0].Filename != "demo-1.0-py3-none-any.whl" {
		t.Fatalf("unexpected entries %+v", entries)
	}
	if entries[0].RequiresPython != ">=3.9" {
		t.Fatalf("unexpected requires_python %q", entries[0].RequiresPython)
	}
}

func TestProjectFilesErrorPropagates(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.statuses["/api/package-proxy/internal/project-files"] = 503
	bridge := newBridge(t, panel)

	if _, err := bridge.ProjectFiles(context.Background(), "Bearer tok", "demo"); err == nil {
		t.Fatal("ProjectFiles() should fail on 503")
	}
}

func TestResolveFileCachedDecision(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.responses["/api/package-proxy/internal/resolve-file"] = map[string]any{
		"filename":   "demo-1.0-py3-none-any.whl",
		"cached_url": "https://objects.example/s3-ticket/pip/objects/demo/demo-1.0-py3-none-any.whl",
		"sha256":     "cd" + strings.Repeat("0", 62),
		"cached":     true,
	}
	bridge := newBridge(t, panel)

	resolution, err := bridge.Resolve(context.Background(), "Bearer tok", "opaque123")
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if !resolution.DirectAllowed {
		t.Fatal("cached decision should allow direct download")
	}
	if resolution.CachedTarget == nil {
		t.Fatal("cached decision should carry a target URL")
	}
	if resolution.ExpectedSHA256 != "cd"+strings.Repeat("0", 62) {
		t.Fatalf("unexpected sha %q", resolution.ExpectedSHA256)
	}
}

func TestResolveFileUncachedDecisionForwards(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.responses["/api/package-proxy/internal/resolve-file"] = map[string]any{
		"filename":   "demo-1.0-py3-none-any.whl",
		"source_url": "https://files.example/demo/demo-1.0-py3-none-any.whl",
		"sha256":     "",
		"cached":     false,
	}
	bridge := newBridge(t, panel)

	resolution, err := bridge.Resolve(context.Background(), "Bearer tok", "opaque123")
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if resolution.DirectAllowed {
		t.Fatal("uncached decision must not allow direct download")
	}
	if resolution.UpstreamTarget == nil || resolution.UpstreamTarget.String() != "https://files.example/demo/demo-1.0-py3-none-any.whl" {
		t.Fatalf("unexpected upstream target %+v", resolution.UpstreamTarget)
	}
}

func TestResolveFileNotFound(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.statuses["/api/package-proxy/internal/resolve-file"] = 404
	bridge := newBridge(t, panel)

	if _, err := bridge.Resolve(context.Background(), "Bearer tok", "opaque123"); err == nil {
		t.Fatal("Resolve() should fail on 404")
	}
}

func TestAuthorizationHeaderForwarded(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.responses["/api/package-proxy/internal/authorize"] = map[string]any{
		"session_id": "s", "group_id": "g", "projects": []string{},
	}
	bridge := newBridge(t, panel)

	_, _ = bridge.AuthorizeSession(context.Background(), "Bearer my-token")
	seen := panel.seenAuths["/api/package-proxy/internal/authorize"]
	if len(seen) != 1 || seen[0] != "Bearer my-token" {
		t.Fatalf("authorization not forwarded verbatim: %v", seen)
	}
	// 令牌本体只经 POST 体，不出现在任何 URL
	for _, body := range panel.bodies {
		if !strings.Contains(body, "Bearer my-token") {
			t.Fatalf("request body missing authorization: %s", body)
		}
	}
}

func TestResolveFileNotReadyPropagatesUnavailable(t *testing.T) {
	panel := newPanelStub("s3cret")
	panel.statuses["/api/package-proxy/internal/resolve-file"] = 503
	bridge := newBridge(t, panel)

	if _, err := bridge.Resolve(context.Background(), "Bearer tok", "opaque123"); err == nil {
		t.Fatal("Resolve() should fail on 503 (not ready)")
	}
}
