package contract

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestReplaceNodeMethodPoliciesKeepsInternalPoliciesAndRejectsInvalidSnapshots(t *testing.T) {
	original := activePolicies.Load()
	t.Cleanup(func() { activePolicies.Store(original) })

	policy := MethodPolicy{
		FullMethod: "/tenon.node.v1.FutureService/NewMethod", Service: "tenon.node.v1.FutureService",
		Method: "NewMethod", PermissionCode: "node.view", AuditCategory: "node.future",
		DefaultTimeoutMs: 15000,
	}
	if err := ReplaceNodeMethodPolicies([]MethodPolicy{policy}); err != nil {
		t.Fatalf("ReplaceNodeMethodPolicies() error = %v", err)
	}
	if _, ok := LookupActiveMethodPolicy(policy.FullMethod); !ok {
		t.Fatal("new Panel policy was not installed")
	}
	if _, ok := LookupActiveMethodPolicy("/tenon.internal.v1.GatewayInternalService/GetGatewayStats"); !ok {
		t.Fatal("internal compiled policy was removed")
	}
	if err := ReplaceNodeMethodPolicies([]MethodPolicy{{FullMethod: "/tenon.node.v1.FutureService/Bad"}}); err == nil {
		t.Fatal("invalid policy snapshot was accepted")
	}
	if _, ok := LookupActiveMethodPolicy(policy.FullMethod); !ok {
		t.Fatal("invalid snapshot replaced the active policy set")
	}
}

func TestFetchNodeMethodPoliciesAuthenticatesAndReplacesSnapshot(t *testing.T) {
	original := activePolicies.Load()
	t.Cleanup(func() { activePolicies.Store(original) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Tenon-Gateway-Secret") != "gateway-secret" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"status":1,"message":"","data":{"policies":[{"full_method":"/tenon.node.v1.LiveService/Watch","service":"tenon.node.v1.LiveService","method":"Watch","critical":false,"permission_code":"node.view","safe_flag":"","default_timeout_ms":20000,"audit_category":"node.live","client_streaming":false,"server_streaming":true}]}}`))
	}))
	defer server.Close()

	if err := FetchNodeMethodPolicies(server.Client(), server.URL, "gateway-secret"); err != nil {
		t.Fatalf("FetchNodeMethodPolicies() error = %v", err)
	}
	policy, ok := LookupActiveMethodPolicy("/tenon.node.v1.LiveService/Watch")
	if !ok || !policy.ServerStreaming || policy.DefaultTimeoutMs != 20000 {
		t.Fatalf("unexpected refreshed policy: %+v, found=%v", policy, ok)
	}
	if err := FetchNodeMethodPolicies(server.Client(), server.URL, "wrong-secret"); err == nil {
		t.Fatal("policy endpoint accepted an invalid gateway secret")
	}
	if _, ok := LookupActiveMethodPolicy("/tenon.node.v1.LiveService/Watch"); !ok {
		t.Fatal("failed refresh changed the active policy snapshot")
	}
}

func TestFetchNodeMethodPoliciesRequiresConfiguration(t *testing.T) {
	if err := FetchNodeMethodPolicies(nil, "", ""); err == nil {
		t.Fatal("missing configuration was accepted")
	}
}

func policyResponse(method string) string {
	return fmt.Sprintf(`{"status":1,"message":"","data":{"policies":[{"full_method":"/tenon.node.v1.TestService/%s","service":"tenon.node.v1.TestService","method":"%s","critical":false,"permission_code":"node.view","safe_flag":"","default_timeout_ms":20000,"audit_category":"node.test","client_streaming":false,"server_streaming":false}]}}`, method, method)
}

func policyTag(body string) string { return fmt.Sprintf(`"sha256-%x"`, sha256.Sum256([]byte(body))) }

func TestConditionalPolicyRefreshScopesSnapshotAndRevocation(t *testing.T) {
	original := activePolicies.Load()
	t.Cleanup(func() { activePolicies.Store(original) })
	body := policyResponse("Before")
	var ifNoneMatch []string
	var responses []int
	var mu sync.Mutex
	conditional := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		ifNoneMatch = append(ifNoneMatch, r.Header.Get("If-None-Match"))
		secret := r.Header.Get("X-Tenon-Gateway-Secret")
		if secret != "first" && secret != "rotated" {
			responses = append(responses, 403)
			http.Error(w, "forbidden", 403)
			return
		}
		tag := policyTag(body)
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			responses = append(responses, 304)
			w.WriteHeader(304)
			return
		}
		responses = append(responses, 200)
		_, _ = fmt.Fprint(w, body)
	}
	server := httptest.NewServer(http.HandlerFunc(conditional))
	defer server.Close()
	refresh := func(s *httptest.Server, secret string) {
		t.Helper()
		if err := FetchNodeMethodPolicies(s.Client(), s.URL, secret); err != nil {
			t.Fatal(err)
		}
	}
	refresh(server, "first")
	initial := activePolicies.Load()
	refresh(server, "first")
	if activePolicies.Load() != initial {
		t.Fatal("304 replaced or reparsed active snapshot")
	}
	if ifNoneMatch[0] != "" || ifNoneMatch[1] != policyTag(body) || responses[1] != 304 {
		t.Fatal("conditional HTTP revalidation missing")
	}
	mu.Lock()
	body = policyResponse("After")
	mu.Unlock()
	refresh(server, "first")
	if _, ok := LookupActiveMethodPolicy("/tenon.node.v1.TestService/Before"); ok {
		t.Fatal("removed policy remains active")
	}
	if _, ok := LookupActiveMethodPolicy("/tenon.node.v1.TestService/After"); !ok {
		t.Fatal("new policy not active")
	}
	if ifNoneMatch[2] != initial.etag || responses[2] != 200 {
		t.Fatal("changed policy did not force replacement")
	}
	refresh(server, "rotated")
	if ifNoneMatch[3] != "" {
		t.Fatal("cached ETag reused across credentials")
	}
	last := activePolicies.Load()
	if err := FetchNodeMethodPolicies(server.Client(), server.URL, "wrong"); err == nil {
		t.Fatal("invalid secret accepted")
	}
	if ifNoneMatch[4] != "" || activePolicies.Load() != last {
		t.Fatal("failed credential refresh changed last-good snapshot")
	}
	other := httptest.NewServer(http.HandlerFunc(conditional))
	defer other.Close()
	refresh(other, "rotated")
	if ifNoneMatch[5] != "" {
		t.Fatal("cached ETag reused across panel origins")
	}
	current := activePolicies.Load()
	other.Close()
	if err := FetchNodeMethodPolicies(other.Client(), other.URL, "rotated"); err == nil {
		t.Fatal("connection error not reported")
	}
	if activePolicies.Load() != current {
		t.Fatal("failed connection changed last-good snapshot")
	}
	refresh(server, "rotated")
	if ifNoneMatch[6] != "" {
		t.Fatal("return to previous origin reused wrong ETag")
	}
}

func TestConditionalPolicyRefreshRejectsUnsolicited304AndInvalidDigest(t *testing.T) {
	original := activePolicies.Load()
	t.Cleanup(func() { activePolicies.Store(original) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", policyTag(policyResponse("Initial")))
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	if err := FetchNodeMethodPolicies(server.Client(), server.URL, "secret"); err == nil || activePolicies.Load() != original {
		t.Fatal("unsolicited 304 accepted")
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", policyTag(policyResponse("Wrong")))
		_, _ = fmt.Fprint(w, policyResponse("Initial"))
	}))
	defer bad.Close()
	if err := FetchNodeMethodPolicies(bad.Client(), bad.URL, "secret"); err == nil || activePolicies.Load() != original {
		t.Fatal("invalid digest accepted")
	}
}

func TestConcurrentPolicyRefreshDoesNotOverwriteLaterSnapshot(t *testing.T) {
	original := activePolicies.Load()
	t.Cleanup(func() { activePolicies.Store(original) })
	entered, release := make(chan struct{}), make(chan struct{})
	second := make(chan struct{})
	var calls int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		method := "Second"
		if call == 1 {
			close(entered)
			<-release
			method = "First"
		} else {
			close(second)
		}
		body := policyResponse(method)
		w.Header().Set("ETag", policyTag(body))
		_, _ = fmt.Fprint(w, body)
	}))
	defer server.Close()
	errs := make(chan error, 2)
	go func() { errs <- FetchNodeMethodPolicies(server.Client(), server.URL, "secret") }()
	<-entered
	go func() { errs <- FetchNodeMethodPolicies(server.Client(), server.URL, "secret") }()
	// A second refresh must not issue/finish an overlapping request while the first is blocked.
	select {
	case <-second:
		close(release)
		t.Fatal("concurrent requests can install stale policies out of order")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := LookupActiveMethodPolicy("/tenon.node.v1.TestService/Second"); !ok {
		t.Fatal("later snapshot not installed")
	}
	if _, ok := LookupActiveMethodPolicy("/tenon.node.v1.TestService/First"); ok {
		t.Fatal("stale snapshot remains active")
	}
}

func TestConditionalPolicyRefreshRejectsMismatched304AndSupportsOldPanel(t *testing.T) {
	original := activePolicies.Load()
	t.Cleanup(func() { activePolicies.Store(original) })
	var count int
	var conditions []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		conditions = append(conditions, r.Header.Get("If-None-Match"))
		body := policyResponse("Current")
		switch count {
		case 1:
			w.Header().Set("ETag", policyTag(body))
			_, _ = fmt.Fprint(w, body)
		case 2:
			w.Header().Set("ETag", policyTag(policyResponse("Different")))
			w.WriteHeader(http.StatusNotModified)
		case 3, 4:
			// Older Django's ConditionalGetMiddleware computes a generic ETag, not the verified policy contract.
			w.Header().Set("ETag", `"legacy-md5"`)
			_, _ = fmt.Fprint(w, body)
		}
	}))
	defer server.Close()
	refresh := func() error { return FetchNodeMethodPolicies(server.Client(), server.URL, "secret") }
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	first := activePolicies.Load()
	if err := refresh(); err == nil || activePolicies.Load() != first {
		t.Fatal("mismatched 304 accepted")
	}
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	if conditions[0] != "" || conditions[1] != first.etag || conditions[2] != first.etag || conditions[3] != "" {
		t.Fatalf("unexpected conditional requests: %+v", conditions)
	}
}
