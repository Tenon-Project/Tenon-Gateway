// 分片流式取件：按偏移逐段拉取缓存侧分片对象（每段 8MiB）流式回写执行端，
// 累计 SHA-256 在末段与引用表期望摘要比对；分片状态不可用时指数退避重试。
package pipproxy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// StreamResolver 是带偏移取件的决策扩展：ResolveAt 返回从 offset 起的下一
// 段取件决策（Stream 非空表示仍有后续分片，ChunkURL 为该段对象地址）。
type StreamResolver interface {
	ResolveAt(ctx context.Context, authorization, id, filename string, offset int64) (*FileResolution, error)
}

// resolveStreamPart 解析下一分片状态；ErrUnavailable（分片尚未就绪）时按
// 250ms 起指数退避重试，至多 3 次后返回最后错误。
func resolveStreamPart(ctx context.Context, reader StreamResolver, auth, id, filename string, offset int64) (*FileResolution, error) {
	for attempt := 0; ; attempt++ {
		file, err := reader.ResolveAt(ctx, auth, id, filename, offset)
		if !errors.Is(err, ErrUnavailable) || attempt >= 3 {
			return file, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After((250 * time.Millisecond) << attempt):
		}
	}
}

// streamParts 执行分片流式取件主循环：逐段核验状态（文件名 / 摘要绑定不得
// 漂移）、拉取对象回写并累计摘要，末段比对期望摘要。已写出字节后的失败以
// ErrAbortHandler 中断连接（状态码已发出，不能伪造完整响应）。
func (s *Server) streamParts(w http.ResponseWriter, r *http.Request, reader StreamResolver, file *FileResolution, filename string) {
	var offset int64
	auth, id, digest := r.Header.Get("Authorization"), file.OpaqueID, file.ExpectedSHA256
	hash := sha256.New()
	// 失败处理：已写出部分字节时只能中断连接，未写出时返回 503。
	fail := func() {
		if offset > 0 {
			panic(http.ErrAbortHandler)
		}
		http.Error(w, "download unavailable", http.StatusServiceUnavailable)
	}
	for {
		if file == nil || file.Filename != filename || file.ExpectedSHA256 != digest && digest != "" {
			fail()
			return
		}
		// 无流状态且未开始：退回单次决策（直连跳转或网关转发）
		if file.Stream == "" && offset == 0 {
			if file.CachedTarget != nil && file.DirectAllowed {
				w.Header().Set("Cache-Control", "private, no-store")
				http.Redirect(w, r, file.CachedTarget.String(), http.StatusFound)
			} else {
				s.transferFile(w, r, file)
			}
			return
		}

		target := file.ChunkURL
		final := file.Stream == ""
		if final {
			if file.CachedTarget == nil {
				fail()
				return
			}
			target = file.CachedTarget.String()
		}
		// 分片未就绪（无对象地址）或非末段的 HEAD / Range：等待就绪信号，
		// 无 WaitPart 注入时每次最多等 1s 后重查状态
		if target == "" || (!final && (r.Method == http.MethodHead || r.Header.Get("Range") != "")) {
			if s.cfg.WaitPart != nil {
				s.cfg.WaitPart(r.Context(), file.Stream)
			} else {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(time.Second):
				}
			}
		} else {
			req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
			if err != nil {
				fail()
				return
			}
			if final {
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
			}
			resp, err := s.newTransferClient().Do(req)
			if err != nil {
				fail()
				return
			}
			// 分片响应形状校验：非末段必须 200 + 整 8MiB，末段必须 206；
			// 累计字节不得超转发上限
			if (!final && (resp.StatusCode != 200 || resp.ContentLength != 8<<20)) ||
				(final && resp.StatusCode != 206) || resp.ContentLength < 1 ||
				(s.transfer.MaxForwardBytes > 0 && offset+resp.ContentLength > s.transfer.MaxForwardBytes) {
				resp.Body.Close()
				slog.Warn("pip object response invalid", "status", resp.StatusCode, "length", resp.ContentLength, "bytes", offset)
				fail()
				return
			}
			if offset == 0 {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Cache-Control", "private, no-store")
			}
			// 边回写边累计摘要；短读或拷贝错误即失败
			n, err := io.CopyBuffer(io.MultiWriter(w, hash), resp.Body, make([]byte, s.copyBuffer()))
			resp.Body.Close()
			offset += n
			if err != nil || n != resp.ContentLength {
				fail()
				return
			}
			// 末段：累计 SHA-256 与期望摘要比对，不符即中断
			if final {
				if fmt.Sprintf("%x", hash.Sum(nil)) != digest {
					slog.Warn("pip digest mismatch", "bytes", offset)
					fail()
				}
				return
			}
			// 逐段 flush 让执行端尽早收数；flush 失败视为连接断开
			if http.NewResponseController(w).Flush() != nil {
				return
			}
		}
		next, err := resolveStreamPart(r.Context(), reader, auth, id, filename, offset)
		if err != nil {
			slog.Warn("pip stream state unavailable", "bytes", offset, "reason", fmt.Sprintf("%T", err))
			fail()
			return
		}
		file = next
	}
}
