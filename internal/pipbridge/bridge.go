// Package pipbridge 把 Panel 内部桥三端点适配为 pipproxy 的策略视图。
//
// 网关不直连业务数据库：AuthorizeSession / ProjectFiles / Resolve 全部
// 经 X-Tenon-Gateway-Secret 调 Panel（api/package-proxy/internal/*），
// 逐次校验、短超时、fail-closed（Panel 不可达或返回异常状态时按 503
// 语义拒绝，不降级放行）。令牌只经 POST 体转发，不落日志、不进 URL。
package pipbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"tenon/gateway/internal/pipproxy"
)

// Config 是桥接客户端配置。
type Config struct {
	PanelURL string // Panel 内部基址（如 http://panel-internal:8000）
	Secret   string // X-Tenon-Gateway-Secret
	// Client 可注入测试客户端；nil 时按 Timeout 自建。
	Client *http.Client
	// Timeout 单次桥接请求上限（0 用默认 10s）。
	Timeout time.Duration
	// ObjectBaseURL 是缓存对象对外只读基址（S3 票据代理形态；
	// 空串时命中缓存也只走网关转发，不签发跳转）。
	ObjectBaseURL string
}

const (
	authorizePath  = "/api/package-proxy/internal/authorize"
	projectPath    = "/api/package-proxy/internal/project-files"
	resolvePath    = "/api/package-proxy/internal/resolve-file"
	maxBodyBytes   = 8 << 20
	defaultTimeout = 10 * time.Second
)

// Bridge 实现 pipproxy.PolicyProvider、pipproxy.ProjectFilesProvider 与
// pipproxy.Resolver 三个接口。
type Bridge struct {
	cfg    Config
	client *http.Client
}

// NewBridge 构造桥接客户端。
func NewBridge(cfg Config) *Bridge {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	return &Bridge{cfg: cfg, client: client}
}

// callPOST 执行一次内部桥调用并把 data 解到 out（严格未知字段拒绝）。
func (b *Bridge) callPOST(ctx context.Context, path string, payload any, out any) error {
	if b.cfg.PanelURL == "" || b.cfg.Secret == "" {
		return fmt.Errorf("pip bridge is not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.PanelURL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenon-Gateway-Secret", b.cfg.Secret)
	resp, err := b.client.Do(req)
	if err != nil {
		// 网络/超时故障：fail-closed，映射为不可用而非未授权
		return errors.Join(pipproxy.ErrUnavailable, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return pipproxy.ErrUnauthorized
	case resp.StatusCode == http.StatusForbidden:
		return pipproxy.ErrForbidden
	case resp.StatusCode == http.StatusNotFound:
		return pipproxy.ErrNotFound
	case resp.StatusCode == http.StatusServiceUnavailable:
		return pipproxy.ErrUnavailable
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return fmt.Errorf("%w: panel HTTP %d", pipproxy.ErrUnavailable, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return errors.Join(pipproxy.ErrUnavailable, err)
	}
	if len(raw) > maxBodyBytes {
		return fmt.Errorf("%w: bridge response exceeds limit", pipproxy.ErrUnavailable)
	}
	var envelope struct {
		Status int             `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return fmt.Errorf("%w: decode bridge response: %v", pipproxy.ErrUnavailable, err)
	}
	if envelope.Status != 1 {
		return pipproxy.ErrUnauthorized
	}
	if out != nil {
		dataDecoder := json.NewDecoder(bytes.NewReader(envelope.Data))
		dataDecoder.DisallowUnknownFields()
		if err := dataDecoder.Decode(out); err != nil {
			return fmt.Errorf("%w: decode bridge data: %v", pipproxy.ErrUnavailable, err)
		}
	}
	return nil
}

// AuthorizeSession 实现 pipproxy.PolicyProvider（索引根页/项目页鉴权）。
func (b *Bridge) AuthorizeSession(ctx context.Context, authorization string) (*pipproxy.SessionPolicy, error) {
	var data struct {
		SessionID string   `json:"session_id"`
		GroupID   string   `json:"group_id"`
		Projects  []string `json:"projects"`
	}
	if err := b.callPOST(ctx, authorizePath, map[string]string{"authorization": authorization}, &data); err != nil {
		return nil, err
	}
	if data.SessionID == "" {
		return nil, pipproxy.ErrUnauthorized
	}
	return &pipproxy.SessionPolicy{
		SessionID:   data.SessionID,
		GroupID:     data.GroupID,
		ProjectList: data.Projects,
	}, nil
}

// ProjectFiles 实现 pipproxy.ProjectFilesProvider（项目页候选文件）。
func (b *Bridge) ProjectFiles(ctx context.Context, authorization, canonical string) ([]pipproxy.ProjectFileEntry, error) {
	var data struct {
		Files []struct {
			Filename       string            `json:"filename"`
			Hashes         map[string]string `json:"hashes"`
			RequiresPython string            `json:"requires_python"`
			Yanked         bool              `json:"yanked"`
			YankedReason   string            `json:"yanked_reason"`
		} `json:"files"`
	}
	payload := map[string]string{"authorization": authorization, "canonical_name": canonical}
	if err := b.callPOST(ctx, projectPath, payload, &data); err != nil {
		return nil, err
	}
	entries := make([]pipproxy.ProjectFileEntry, 0, len(data.Files))
	for _, file := range data.Files {
		if file.Filename == "" {
			return nil, fmt.Errorf("%w: bridge returned empty filename", pipproxy.ErrUnavailable)
		}
		metadataHash := file.Hashes["sha256"]
		entries = append(entries, pipproxy.ProjectFileEntry{
			Filename:       file.Filename,
			Hashes:         file.Hashes,
			RequiresPython: file.RequiresPython,
			Yanked:         file.Yanked,
			YankedReason:   file.YankedReason,
			CoreMetadata:   metadataHash,
			MetadataField:  "core-metadata",
		})
	}
	return entries, nil
}

// Resolve 实现 pipproxy.Resolver（文件取件决策）。
func (b *Bridge) Resolve(ctx context.Context, authorization, opaqueID string) (*pipproxy.FileResolution, error) {
	var data struct {
		Filename  string `json:"filename"`
		ObjectKey string `json:"object_key"`
		SourceURL string `json:"source_url"`
		SHA256    string `json:"sha256"`
		Cached    bool   `json:"cached"`
	}
	payload := map[string]string{"authorization": authorization, "opaque_id": opaqueID}
	if err := b.callPOST(ctx, resolvePath, payload, &data); err != nil {
		return nil, err
	}
	if data.Filename == "" {
		return nil, pipproxy.ErrNotFound
	}
	resolution := &pipproxy.FileResolution{
		OpaqueID:       opaqueID,
		Filename:       data.Filename,
		ExpectedSHA256: data.SHA256,
	}
	if data.Cached && data.ObjectKey != "" && b.cfg.ObjectBaseURL != "" {
		target, err := url.Parse(b.cfg.ObjectBaseURL)
		if err == nil && target.Scheme != "" && target.Host != "" {
			// 路径拼接保持原始编码（对象键含 %2B 等必须原样保留）
			target.Path = stringsTrimSuffix(target.Path, "/") + "/" + data.ObjectKey
			resolution.CachedTarget = target
			resolution.DirectAllowed = true
		}
	}
	if !resolution.DirectAllowed {
		// 未命中或无对外对象基址：网关流式转发受控回源地址
		if data.SourceURL == "" {
			return nil, pipproxy.ErrUnavailable
		}
		target, err := url.Parse(data.SourceURL)
		if err != nil || target.Scheme == "" || target.Host == "" {
			return nil, pipproxy.ErrUnavailable
		}
		resolution.UpstreamTarget = target
	}
	return resolution, nil
}

// ResolveFile 实现 pipproxy.PolicyProvider 的引用绑定校验。
//
// 网关把 opaque 引用经同一内部端点解析后投影为 FileTarget（文件名绑
// 定 + 短期地址），供 handleFileDownload 校验文件名一致后按决策链取件。
func (b *Bridge) ResolveFile(ctx context.Context, authorization, opaqueID string) (*pipproxy.FileTarget, error) {
	resolution, err := b.Resolve(ctx, authorization, opaqueID)
	if err != nil {
		return nil, err
	}
	target := resolution.CachedTarget
	if target == nil {
		target = resolution.UpstreamTarget
	}
	if target == nil {
		return nil, pipproxy.ErrUnavailable
	}
	return &pipproxy.FileTarget{
		Filename: resolution.Filename,
		Target:   target,
	}, nil
}

// stringsTrimSuffix 避免为单个调用引入整个 strings 包别名的局部包装。
func stringsTrimSuffix(s, suffix string) string {
	for len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)]
	}
	return s
}
