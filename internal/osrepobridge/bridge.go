// Package osrepobridge 把 OS 仓库数据面（apt/yum/apk 代理）连接到私有 Panel
// 控制面：鉴权、路径解析与分块取件决策全部经 X-Tenon-Gateway-Secret 调
// Panel 内部端点（api/os-package-proxy/internal/*），fail-closed——桥未配置、
// Panel 不可达或响应异常时一律拒绝，不降级放行。
package osrepobridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"tenon/gateway/internal/osrepoproxy"
	"time"
)

// Bridge 是 osrepoproxy 到 Panel 控制面的 HTTP 桥客户端。
type Bridge struct {
	base, secret string
	client       *http.Client
}

// New 构造桥客户端：禁代理、禁重定向、8 秒超时，防止凭据被转发到第三方。
func New(base, secret string) *Bridge {
	return &Bridge{base: strings.TrimSuffix(base, "/"), secret: secret, client: &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// call 执行一次内部桥调用：密钥或基址未配置即拒绝（503），响应体限长 32 KiB，
// 顶层 envelope 与 data 载荷都严格解码（未知字段拒绝）。
func (b *Bridge) call(ctx context.Context, endpoint string, input map[string]string) (osrepoproxy.Decision, int, error) {
	var out osrepoproxy.Decision
	if b.secret == "" || b.base == "" {
		return out, 503, errors.New("bridge disabled")
	}
	body, e := json.Marshal(input)
	if e != nil {
		return out, 503, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", b.base+"/api/os-package-proxy/internal/"+endpoint, bytes.NewReader(body))
	if e != nil {
		return out, 503, e
	}
	req.Header.Set("X-Tenon-Gateway-Secret", b.secret)
	req.Header.Set("Content-Type", "application/json")
	r, e := b.client.Do(req)
	if e != nil {
		return out, 503, e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return out, r.StatusCode, errors.New("bridge rejected request")
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, 32769))
	if e != nil || len(raw) > 32768 {
		return out, 503, errors.New("invalid bridge body")
	}
	var envelope struct {
		Status int             `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if e = json.Unmarshal(raw, &envelope); e != nil || envelope.Status != 1 {
		return out, 503, errors.New("invalid bridge response")
	}
	decoder := json.NewDecoder(bytes.NewReader(envelope.Data))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&out); e != nil {
		return out, 503, e
	}
	return out, 200, nil
}

// Check 校验仓库访问授权；Panel 返回非 "authorized" 状态时按 503 拒绝。
func (b *Bridge) Check(ctx context.Context, auth, format, repo string) (int, error) {
	d, s, e := b.call(ctx, "authorize", map[string]string{"authorization": auth, "repository": repo, "format": format})
	if e == nil && d.State != "authorized" {
		return 503, errors.New("unrecognized authorization")
	}
	return s, e
}

// Resolve 请求 Panel 对仓库内路径做取件决策（缓存直跳或受控回源）。
func (b *Bridge) Resolve(ctx context.Context, auth, format, repo, path string) (osrepoproxy.Decision, int, error) {
	return b.call(ctx, "resolve-path", map[string]string{"authorization": auth, "repository": repo, "format": format, "path": path})
}

// Part 是 Resolve 的断点续传形态：附带偏移量与代际号，用于大文件分块取件。
func (b *Bridge) Part(ctx context.Context, auth, format, repo, path string, offset, generation int64) (osrepoproxy.Decision, int, error) {
	return b.call(ctx, "resolve-path", map[string]string{"authorization": auth, "repository": repo, "format": format, "path": path,
		"offset": strconv.FormatInt(offset, 10), "generation": strconv.FormatInt(generation, 10)})
}
