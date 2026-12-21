// 网关流式转发：未命中缓存或执行端不可直连时的受控回源（T08）。
//
// 转发原则：只访问 FileResolution 给出的受控地址（不透传任意 URL）；
// 有限缓冲（不整载入内存）；Range / If-None-Match 等条件头原样转发；
// 响应流式回写执行端；摘要校验失败的缓存写入在 Panel 侧取消发布。
package pipproxy

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"time"
)

// TransferConfig 是转发执行参数。
type TransferConfig struct {
	// Client 用于回源请求（nil 时用默认超时的 http.Client）。
	Client *http.Client
	// MaxCopyBuffer 是流式转发缓冲上限（字节）。
	MaxCopyBuffer int
	// RequestTimeout 是回源整请求超时（含读流）。
	RequestTimeout time.Duration
	// MaxForwardBytes 是单次转发字节上限（防异常上游拖垮网关）。
	MaxForwardBytes int64
}

// DefaultTransferConfig 返回生产默认参数。
func DefaultTransferConfig() TransferConfig {
	return TransferConfig{
		MaxCopyBuffer:   64 * 1024,
		RequestTimeout:  30 * time.Minute,
		MaxForwardBytes: 8 * 1024 * 1024 * 1024,
	}
}

// newTransferClient 构造或复用回源客户端。
func (s *Server) newTransferClient() *http.Client {
	if s.transfer.Client != nil {
		return s.transfer.Client
	}
	return &http.Client{
		Timeout: s.transfer.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// transferFile 把文件经网关流式转发给执行端。
func (s *Server) transferFile(w http.ResponseWriter, r *http.Request, resolution *FileResolution) {
	target := resolution.UpstreamTarget
	if target == nil {
		// 既无缓存跳转也无回源地址：缓存未就绪，不可伪造成功
		http.Error(w, "file not ready", http.StatusServiceUnavailable)
		return
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target.String(), nil)
	if err != nil {
		http.Error(w, "bad gateway target", http.StatusBadGateway)
		return
	}
	// 条件请求与 Range 原样转发；身份头不转发（回源不带会话凭证）
	if rng := r.Header.Get("Range"); rng != "" {
		upstreamReq.Header.Set("Range", rng)
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		upstreamReq.Header.Set("If-None-Match", inm)
	}
	if im := r.Header.Get("If-Modified-Since"); im != "" {
		upstreamReq.Header.Set("If-Modified-Since", im)
	}

	resp, err := s.newTransferClient().Do(upstreamReq)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		http.Error(w, "range not satisfiable", http.StatusRequestedRangeNotSatisfiable)
		return
	case resp.StatusCode == http.StatusNotModified:
		w.WriteHeader(http.StatusNotModified)
		return
	case resp.StatusCode >= 300:
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}

	// 透传与内容相关的头；丢弃 Set-Cookie 等会话语义头
	for _, header := range []string{"Content-Type", "Content-Length", "Content-Range", "ETag", "Last-Modified", "Accept-Ranges"} {
		if value := resp.Header.Get(header); value != "" {
			w.Header().Set(header, value)
		}
	}
	verify := resp.StatusCode == http.StatusOK && resolution.ExpectedSHA256 != "" && r.Method == http.MethodGet
	if verify {
		w.Header().Del("Content-Length")
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	// MaxForwardBytes 以真实流计数执行（Content-Length 可被上游伪造，
	// 截断以实际转发字节为准）；超限断流，网关连接不被拖垮
	bodyReader := io.Reader(resp.Body)
	if s.transfer.MaxForwardBytes > 0 {
		bodyReader = io.LimitReader(resp.Body, s.transfer.MaxForwardBytes+1)
	}
	buf := make([]byte, s.copyBuffer())
	var targetWriter io.Writer = w
	digest := sha256.New()
	if verify {
		targetWriter = io.MultiWriter(w, digest)
	}
	copied, copyErr := io.CopyBuffer(targetWriter, bodyReader, buf)
	if copyErr != nil || (s.transfer.MaxForwardBytes > 0 && copied > s.transfer.MaxForwardBytes) ||
		(verify && fmt.Sprintf("%x", digest.Sum(nil)) != resolution.ExpectedSHA256) {
		panic(http.ErrAbortHandler)
	}
}

// copyBuffer 返回流式拷贝缓冲大小。
func (s *Server) copyBuffer() int {
	if s.transfer.MaxCopyBuffer > 0 {
		return s.transfer.MaxCopyBuffer
	}
	return 64 * 1024
}

// formatByteCount 供日志/计量输出（不含查询串）。
func formatByteCount(n int64) string {
	return fmt.Sprintf("%d", n)
}
