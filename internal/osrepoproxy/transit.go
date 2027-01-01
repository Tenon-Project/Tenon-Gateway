package osrepoproxy

// An optional read-only, private volume shared only with the verified-package Worker.
// No path from the HTTP request or Panel decision is directly joined to the filesystem.
import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func transitFile(d Decision) (*os.File, error) {
	base := os.Getenv("TENON_OS_REPO_TRANSIT_ROOT")
	if !filepath.IsAbs(base) || base == "/" || !sum.MatchString(d.TransitID) || !sum.MatchString(d.SHA256) || d.Size < 0 || d.Size > 128<<20 {
		return nil, errors.New("invalid transient object")
	}
	slot, _ := strconv.ParseUint(d.TransitID[:2], 16, 8)
	root, e := os.OpenRoot(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	name := strconv.Itoa(int(slot)%4) + "/" + d.TransitID + ".blob"
	st, e := root.Lstat(name)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0222 != 0 || st.Size() != d.Size {
		return nil, errors.New("transient object missing")
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, e
	}
	live, e := f.Stat()
	if e != nil || !os.SameFile(st, live) {
		f.Close()
		return nil, errors.New("transient object changed")
	}
	return f, nil
}

type offsetBody struct {
	io.Reader
	io.Closer
}

func (s *Server) openDecision(ctx context.Context, d Decision, start, end int64, partial bool) (*http.Response, error) {
	if d.State == "transit" {
		f, e := transitFile(d)
		if e != nil {
			return nil, e
		}
		h := make(http.Header)
		status := 200
		size := end - start + 1
		if partial {
			h.Set("Content-Range", "bytes "+strconv.FormatInt(start, 10)+"-"+strconv.FormatInt(end, 10)+"/"+strconv.FormatInt(d.Size, 10))
			status = 206
		}
		return &http.Response{StatusCode: status, Header: h, ContentLength: size, Body: offsetBody{io.NewSectionReader(f, start, size), f}}, nil
	}
	req, e := http.NewRequestWithContext(ctx, "GET", d.URL, nil)
	if e != nil {
		return nil, e
	}
	if partial {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(start, 10)+"-"+strconv.FormatInt(end, 10))
	}
	return s.client.Do(req)
}
func validOrigin(raw, allowed string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.User == nil && u.Fragment == "" && (u.Scheme == "https" || u.Scheme == "http") && u.Scheme+"://"+u.Host == allowed
}
func directAllowed(r *http.Request, d Decision, storage string) bool {
	if os.Getenv("TENON_OS_PROXY_DIRECT_DOWNLOAD") != "1" || r.Header.Get("X-Tenon-Direct-Download") != "1" || d.State != "ready" || r.Method != "GET" || !validOrigin(d.URL, storage) || os.Getenv("TENON_OS_PROXY_DIRECT_STORAGE_ORIGIN") != storage {
		return false
	}
	u, e := url.Parse(d.URL)
	if e != nil || u.Scheme != "https" {
		return false
	}
	from, e := url.Parse("//" + r.Host)
	if e != nil || from.Hostname() == "" {
		return false
	}
	a, b := strings.ToLower(from.Hostname()), strings.ToLower(u.Hostname())
	// Some clients forward Authorization to subdomains. Only an explicitly selected
	// destination outside the requesting hostname/suffix may get a direct signed URL.
	return a != b && !strings.HasSuffix(b, "."+a) && !strings.HasSuffix(a, "."+b)
}
