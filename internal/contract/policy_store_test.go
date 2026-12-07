package contract

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
