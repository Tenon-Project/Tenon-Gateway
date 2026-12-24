package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var policyETagPattern = regexp.MustCompile(`^"sha256-[0-9a-f]{64}"$`)

var nodeRPCNamePattern = regexp.MustCompile(`^/tenon\.node\.v1\.[A-Za-z][A-Za-z0-9]*/[A-Za-z][A-Za-z0-9]*$`)

type policySnapshot struct {
	policies       map[string]MethodPolicy
	etag           string
	panelURL       string
	credentialHash [32]byte
}

var activePolicies atomic.Pointer[policySnapshot]
var policyUpdateMu sync.Mutex

func init() {
	initial := make(map[string]MethodPolicy, len(MethodPolicies))
	for method, policy := range MethodPolicies {
		initial[method] = policy
	}
	activePolicies.Store(&policySnapshot{policies: initial})
}

// LookupActiveMethodPolicy checks the compiled policy set plus the latest Panel policy snapshot.
func LookupActiveMethodPolicy(fullMethod string) (MethodPolicy, bool) {
	snapshot := activePolicies.Load()
	if snapshot == nil {
		return MethodPolicy{}, false
	}
	policy, ok := snapshot.policies[fullMethod]
	return policy, ok
}

// ReplaceNodeMethodPolicies atomically replaces node RPC policies while retaining internal policies.
func ReplaceNodeMethodPolicies(policies []MethodPolicy) error {
	policyUpdateMu.Lock()
	defer policyUpdateMu.Unlock()
	return replaceNodeMethodPolicies(policies, "", "", [32]byte{})
}

func replaceNodeMethodPolicies(policies []MethodPolicy, etag, panelURL string, credentialHash [32]byte) error {
	if len(policies) == 0 {
		return errors.New("empty node RPC policy snapshot")
	}

	current := activePolicies.Load()
	next := make(map[string]MethodPolicy, len(policies)+len(MethodPolicies))
	for method, policy := range current.policies {
		if !strings.HasPrefix(policy.Service, "tenon.node.v1.") {
			next[method] = policy
		}
	}
	for _, policy := range policies {
		if !nodeRPCNamePattern.MatchString(policy.FullMethod) || policy.Service == "" || policy.Method == "" ||
			!strings.HasPrefix(policy.Service, "tenon.node.v1.") ||
			policy.FullMethod != "/"+policy.Service+"/"+policy.Method ||
			strings.TrimSpace(policy.PermissionCode) == "" || strings.TrimSpace(policy.AuditCategory) == "" ||
			policy.DefaultTimeoutMs > uint32((10*time.Minute)/time.Millisecond) {
			return fmt.Errorf("invalid node RPC policy for %q", policy.FullMethod)
		}
		if _, exists := next[policy.FullMethod]; exists {
			return fmt.Errorf("duplicate or reserved node RPC policy %q", policy.FullMethod)
		}
		next[policy.FullMethod] = policy
	}
	activePolicies.Store(&policySnapshot{policies: next, etag: etag, panelURL: panelURL, credentialHash: credentialHash})
	return nil
}

// FetchNodeMethodPolicies retrieves the current generated Panel policy set using the gateway secret.
func FetchNodeMethodPolicies(client *http.Client, panelURL, secret string) error {
	if client == nil || strings.TrimSpace(panelURL) == "" || strings.TrimSpace(secret) == "" {
		return errors.New("gateway policy sync is not configured")
	}
	// Serialize refreshes so an older concurrent response cannot replace a newer snapshot.
	policyUpdateMu.Lock()
	defer policyUpdateMu.Unlock()
	panelURL = strings.TrimRight(panelURL, "/")
	credentialHash := sha256.Sum256([]byte(secret))
	snapshot := activePolicies.Load()
	req, err := http.NewRequest(http.MethodGet, panelURL+"/api/auth/node/method-policies", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Tenon-Gateway-Secret", secret)
	if snapshot != nil && snapshot.panelURL == panelURL && snapshot.credentialHash == credentialHash && snapshot.etag != "" {
		req.Header.Set("If-None-Match", snapshot.etag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		requested := req.Header.Get("If-None-Match")
		if requested == "" || resp.Header.Get("ETag") != requested {
			return errors.New("Panel returned an unverified node RPC policy 304")
		}
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Panel returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil {
		return fmt.Errorf("read node RPC policy snapshot: %w", err)
	}
	if len(body) > 2<<20 {
		return errors.New("node RPC policy snapshot exceeds 2 MiB")
	}
	etag := resp.Header.Get("ETag")
	if !policyETagPattern.MatchString(etag) {
		// Older Panels may return a generic middleware ETag; keep unconditional refresh compatibility.
		etag = ""
	} else if etag != fmt.Sprintf(`"sha256-%x"`, sha256.Sum256(body)) {
		return errors.New("Panel node RPC policy ETag does not match content")
	}
	var envelope struct {
		Status  int    `json:"status"`
		Message string `json:"message"`
		Data    struct {
			Policies []struct {
				FullMethod       string `json:"full_method"`
				Service          string `json:"service"`
				Method           string `json:"method"`
				Critical         bool   `json:"critical"`
				PermissionCode   string `json:"permission_code"`
				SafeFlag         string `json:"safe_flag"`
				DefaultTimeoutMs uint32 `json:"default_timeout_ms"`
				AuditCategory    string `json:"audit_category"`
				ClientStreaming  bool   `json:"client_streaming"`
				ServerStreaming  bool   `json:"server_streaming"`
			} `json:"policies"`
		} `json:"data"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return fmt.Errorf("decode node RPC policy snapshot: %w", err)
	}
	if envelope.Status != 1 {
		return errors.New("Panel returned an unsuccessful node RPC policy response")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("node RPC policy snapshot contains trailing data")
	}
	policies := make([]MethodPolicy, 0, len(envelope.Data.Policies))
	for _, policy := range envelope.Data.Policies {
		policies = append(policies, MethodPolicy{
			FullMethod: policy.FullMethod, Service: policy.Service, Method: policy.Method,
			Critical: policy.Critical, PermissionCode: policy.PermissionCode, SafeFlag: policy.SafeFlag,
			DefaultTimeoutMs: policy.DefaultTimeoutMs, AuditCategory: policy.AuditCategory,
			ClientStreaming: policy.ClientStreaming, ServerStreaming: policy.ServerStreaming,
		})
	}
	return replaceNodeMethodPolicies(policies, etag, panelURL, credentialHash)
}
