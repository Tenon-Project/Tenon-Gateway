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

type StreamResolver interface {
	ResolveAt(ctx context.Context, authorization, id, filename string, offset int64) (*FileResolution, error)
}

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

func (s *Server) streamParts(w http.ResponseWriter, r *http.Request, reader StreamResolver, file *FileResolution, filename string) {
	var offset int64
	auth, id, digest := r.Header.Get("Authorization"), file.OpaqueID, file.ExpectedSHA256
	hash := sha256.New()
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
			n, err := io.CopyBuffer(io.MultiWriter(w, hash), resp.Body, make([]byte, s.copyBuffer()))
			resp.Body.Close()
			offset += n
			if err != nil || n != resp.ContentLength {
				fail()
				return
			}
			if final {
				if fmt.Sprintf("%x", hash.Sum(nil)) != digest {
					slog.Warn("pip digest mismatch", "bytes", offset)
					fail()
				}
				return
			}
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
