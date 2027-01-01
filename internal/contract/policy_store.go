// Package contract 维护节点 RPC 方法策略快照：编译期内置策略 + Panel 下发的
// 动态节点策略合并为单一查找表（LookupActiveMethodPolicy），供代理引擎做
// 白名单校验。动态快照经 ETag 增量刷新，替换时保留内部策略并做严格校验。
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

// policySnapshot 是一次原子替换的完整策略快照：策略表 + ETag + 来源面板
// + 凭据哈希（后三者用于判断 304 复用是否仍有效）。
type policySnapshot struct {
	policies       map[string]MethodPolicy
	etag           string
	panelURL       string
	credentialHash [32]byte
}

var activePolicies atomic.Pointer[policySnapshot]
var policyUpdateMu sync.Mutex

// init 以编译期内置策略初始化活动快照，保证进程启动即有可用白名单。
func init() {
	initial := make(map[string]MethodPolicy, len(MethodPolicies))
	for method, policy := range MethodPolicies {
		initial[method] = policy
	}
	activePolicies.Store(&policySnapshot{policies: initial})
}

// LookupActiveMethodPolicy 在编译期策略集与最新 Panel 策略快照中查找方法策略。
func LookupActiveMethodPolicy(fullMethod string) (MethodPolicy, bool) {
	snapshot := activePolicies.Load()
	if snapshot == nil {
		return MethodPolicy{}, false
	}
	policy, ok := snapshot.policies[fullMethod]
	return policy, ok
}

// ReplaceNodeMethodPolicies 原子替换节点 RPC 策略，同时保留内部策略。
func ReplaceNodeMethodPolicies(policies []MethodPolicy) error {
	policyUpdateMu.Lock()
	defer policyUpdateMu.Unlock()
	return replaceNodeMethodPolicies(policies, "", "", [32]byte{})
}

// replaceNodeMethodPolicies 校验并原子安装节点策略快照：保留非节点策略，
// 逐条校验方法名形状、服务前缀、权限码、审计类别与超时上限，拒绝重复与保留项。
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

// FetchNodeMethodPolicies 用网关密钥从 Panel 拉取当前生成的策略集；
// 带 ETag 条件请求（If-None-Match），304 时校验回显 ETag 防止伪造，
// 200 时校验 ETag 与内容 SHA-256 一致后原子替换。
func FetchNodeMethodPolicies(client *http.Client, panelURL, secret string) error {
	if client == nil || strings.TrimSpace(panelURL) == "" || strings.TrimSpace(secret) == "" {
		return errors.New("gateway policy sync is not configured")
	}
	// 串行化刷新，防止较旧的并发响应覆盖更新的快照。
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
		// 旧版 Panel 可能返回通用中间件 ETag；保持无条件刷新的兼容性。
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
