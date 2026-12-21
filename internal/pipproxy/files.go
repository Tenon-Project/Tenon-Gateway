// 受控文件下载的解析与跳转决策（T08）。
//
// 按文件引用重新鉴权：缓存命中且执行端可直连 S3 时返回短期只读跳转；
// 不可直连或未命中时由 transfer.go 走网关流式转发。Range / 条件请求
// 语义遵循 HTTP 标准；签名查询串不进日志与缓存。
package pipproxy

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ErrDirectAllowed 表示缓存命中且执行端可直连——服务层应返回跳转。
var ErrDirectAllowed = errors.New("direct download allowed")

// FileResolution 是文件引用解析后的取件决策。
type FileResolution struct {
	Stream   string
	ChunkURL string
	// OpaqueID 是请求里的不透明引用（服务端签发）。
	OpaqueID string
	// Filename 对外文件名（引用表绑定）。
	Filename string
	// CachedTarget 命中缓存时的短期只读地址（可直连跳转用）。
	CachedTarget *url.URL
	// UpstreamTarget 未命中时的受控回源地址（网关转发用）。
	UpstreamTarget *url.URL
	// ExpectedSHA256 强校验摘要（可空：绕开缓存的流式响应必须核实）。
	ExpectedSHA256 string
	// DirectAllowed 执行端能否直连（由 Panel 内部接口按节点判定）。
	DirectAllowed bool
}

// Resolver 是文件取件决策提供方（Panel 内部接口在后续任务接线）。
type Resolver interface {
	// Resolve 按引用与执行端上下文给出取件决策（逐次鉴权）。
	Resolve(ctx context.Context, authorization, opaqueID string) (*FileResolution, error)
}

// handleFileDownload 是文件下载主入口（在 handler.go 的 /files/ 前缀内）。
//
// 决策顺序：
//  1. Resolve 失败 → writeAuthError（401/403/404/503）；
//  2. DirectAllowed && CachedTarget != nil → 302 跳转（短期只读地址）；
//  3. 其余 → transfer 流式转发（回源或缓存侧）。
func (s *Server) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	rest := strings.TrimPrefix(r.URL.Path, s.cfg.BasePath+"/files/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	opaqueID := parts[0]
	filename := parts[1]

	var resolution *FileResolution
	var err error
	if reader, ok := s.cfg.Resolver.(StreamResolver); ok {
		resolution, err = reader.ResolveAt(r.Context(), auth, opaqueID, filename, 0)
		if err == nil && resolution != nil && resolution.Stream != "" {
			s.streamParts(w, r, reader, resolution, filename)
			return
		}
	} else {
		resolution, err = s.resolveFile(r, auth, opaqueID)
	}
	if err != nil {
		writeAuthError(w, err)
		return
	}
	if resolution == nil || resolution.Filename != filename {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if resolution.DirectAllowed && resolution.CachedTarget != nil {
		// 跳转响应不得被共享缓存签名；Location 是短期只读地址
		w.Header().Set("Cache-Control", "private, no-store")
		http.Redirect(w, r, resolution.CachedTarget.String(), http.StatusFound)
		return
	}
	s.transferFile(w, r, resolution)
}

// resolveFile 按配置形态分发到 Resolver；未接线时 503（不静默直连）。
func (s *Server) resolveFile(r *http.Request, auth, opaqueID string) (*FileResolution, error) {
	if s.cfg.Resolver == nil {
		return nil, ErrNotFound
	}
	resolution, err := s.cfg.Resolver.Resolve(r.Context(), auth, opaqueID)
	if err != nil {
		return nil, err
	}
	if resolution == nil {
		return nil, ErrNotFound
	}
	return resolution, nil
}
