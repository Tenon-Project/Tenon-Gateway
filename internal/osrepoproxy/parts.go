package osrepoproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// packagePart 是分块流式传输的单块大小（8 MiB）。
const packagePart int64 = 8 << 20

// partsPolicy 是支持分块取件的扩展策略端口（由 osrepobridge 实现）。
type partsPolicy interface {
	Part(context.Context, string, string, string, string, int64, int64) (Decision, int, error)
}

// streamParts 只读取已发布的整块分片：最后一个字节保留到签名释放摘要匹配为止。
// 代际切换、租约吊销或取件失败都会截断响应，绝不伪装成完整包。
func (s *Server) streamParts(ctx context.Context, w http.ResponseWriter, auth, format, repo, path string, first Decision) {
	policy, ok := s.policy.(partsPolicy)
	if !ok || first.Generation <= 0 || !sum.MatchString(first.SHA256) || first.Size <= packagePart {
		problem(w, 502)
		return
	}
	var offset int64
	h := sha256.New()
	committed := false
	fail := func(status int) {
		if committed {
			panic(http.ErrAbortHandler)
		}
		problem(w, status)
	}
	d := first
	for ctx.Err() == nil {
		if d.State == "part" || d.State == "ready" {
			if d.Generation != first.Generation || d.Size != first.Size || d.SHA256 != first.SHA256 || (d.State == "part" && (d.Offset != offset || offset+packagePart >= first.Size)) {
				fail(502)
				return
			}
			u, e := url.Parse(d.URL)
			if e != nil || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") || u.Scheme+"://"+u.Host != s.storage {
				fail(502)
				return
			}
			req, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
			if e != nil {
				fail(502)
				return
			}
			n := packagePart
			status := 200
			if d.State == "ready" {
				n = d.Size - offset
				if offset > 0 {
					status = 206
					req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
				}
			}
			resp, e := s.client.Do(req)
			if e != nil {
				fail(502)
				return
			}
			if resp.StatusCode == 404 && d.State == "part" {
				// 写入方可能刚刚原子发布了对象并下线了暂存分块：404 视为已发布，继续下一轮。
				resp.Body.Close()
			} else {
				if resp.ContentLength != n || resp.StatusCode != status || (status == 206 && resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", offset, d.Size-1, d.Size)) {
					resp.Body.Close()
					fail(502)
					return
				}
				if !committed {
					w.Header().Set("ETag", strconv.Quote(d.SHA256))
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Length", strconv.FormatInt(d.Size, 10))
					w.WriteHeader(200)
					committed = true
				}
				if d.State == "ready" {
					n--
				}
				reader := io.TeeReader(resp.Body, h)
				_, e = io.CopyN(w, reader, n)
				if e != nil {
					resp.Body.Close()
					fail(502)
					return
				}
				offset += n
				if d.State == "ready" {
					var tail [1]byte
					_, e = io.ReadFull(reader, tail[:])
					resp.Body.Close()
					if e != nil || hex.EncodeToString(h.Sum(nil)) != first.SHA256 {
						fail(502)
						return
					}
					_, _ = w.Write(tail[:])
					return
				}
				resp.Body.Close()
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
		} else if d.State != "pending" {
			fail(503)
			return
		}
		if d.State == "pending" {
			select {
			case <-ctx.Done():
				fail(503)
				return
			case <-time.After(250 * time.Millisecond):
			}
		}
		next, code, err := policy.Part(ctx, auth, format, repo, path, offset, first.Generation)
		if err != nil || code != 200 {
			fail(code)
			return
		}
		d = next
	}
	fail(503)
}
