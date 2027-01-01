// Package osrepoproxy 实现只读的 APT/YUM/APK 仓库数据面：路径白名单校验、
// Panel 鉴权与取件决策、并发限额、断点续传（Range）与 SHA-256 完整性校验，
// 全部决策经 Policy 接口（osrepobridge）委托 Panel 控制面。
package osrepoproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Decision 是 Panel 对一次仓库取件的决策：ready 表示可直取，part 表示
// 需分块流式传输，transit 表示回源产物已落在共享中转卷、由网关本地直出，
// pending 表示仍在准备中，capacity 表示容量受限（对应 507）；含 URL、
// SHA-256、大小与修改时间。
type Decision struct {
	Generation int64  `json:"generation,omitempty"`
	Offset     int64  `json:"offset,omitempty"`
	State      string `json:"state"`
	TransitID  string `json:"transit_id,omitempty"`
	URL        string `json:"url,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Size       int64  `json:"size,omitempty"`
	Modified   string `json:"last_modified,omitempty"`
}

// Policy 是仓库代理的鉴权与取件决策端口（由 osrepobridge 实现，委托 Panel）。
type Policy interface {
	Check(context.Context, string, string, string) (int, error)
	Resolve(context.Context, string, string, string, string) (Decision, int, error)
}

// Server 是仓库代理 HTTP 入口：并发槽位限额、请求超时、受控回源客户端。
type Server struct {
	policy  Policy
	client  *http.Client
	storage string
	slots   chan struct{}
	timeout time.Duration
}

// New 构造仓库代理：并发限额缺省 32、超时缺省 75s；回源客户端禁代理、
// 禁重定向、禁压缩，防止凭据外泄与内容被篡改。
func New(policy Policy, storage string, limit int, timeout time.Duration) *Server {
	if limit < 1 {
		limit = 32
	}
	if timeout <= 0 {
		timeout = 75 * time.Second
	}
	return &Server{policy: policy, storage: strings.TrimSuffix(storage, "/"), slots: make(chan struct{}, limit), timeout: timeout,
		client: &http.Client{Transport: &http.Transport{Proxy: nil, DisableCompression: true, ResponseHeaderTimeout: 10 * time.Second, MaxIdleConnsPerHost: limit},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

var slug = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var segment = regexp.MustCompile("^[A-Za-z0-9_+~:@.-]{1,255}$")
var sum = regexp.MustCompile("^[0-9a-f]{64}$")

// parts 解析并校验请求 URL：仅允许 /apt|yum|apk/<repo>/<path> 形状，
// 拒绝超长路径、查询串、编码的斜杠/反斜杠/双重编码、点路径与非法段。
func parts(u *url.URL) (string, string, string, bool) {
	path := u.Path
	escaped := strings.ToLower(u.EscapedPath())
	if len(path) > 2200 || u.RawQuery != "" || u.ForceQuery || strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") || strings.Contains(escaped, "%25") {
		return "", "", "", false
	}
	p := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(p) < 3 || !strings.HasPrefix(path, "/") || (p[0] != "apt" && p[0] != "yum" && p[0] != "apk") || !slug.MatchString(p[1]) {
		return "", "", "", false
	}
	for _, v := range p[2:] {
		if v == "." || v == ".." || !segment.MatchString(v) {
			return "", "", "", false
		}
	}
	return p[0], p[1], strings.Join(p[2:], "/"), true
}

// problem 输出统一的错误响应；401 附带 Basic 认证质询，非法状态码归一为 503。
func problem(w http.ResponseWriter, status int) {
	switch status {
	case 400, 401, 403, 404, 416, 429, 502, 503, 507:
	default:
		status = 503
	}
	if status == 401 {
		w.Header().Set("WWW-Authenticate", `Basic realm="Tenon"`)
	}
	http.Error(w, http.StatusText(status), status)
}

// requestedRange 解析单段 Range 头（bytes=start-end / bytes=-suffix），
// 越界自动收敛到文件尾；多段、非法数字或空范围返回错误。
func requestedRange(s string, n int64) (int64, int64, error) {
	bad := errors.New("invalid range")
	if !strings.HasPrefix(s, "bytes=") || strings.Contains(s, ",") || n == 0 {
		return 0, 0, bad
	}
	a, b, ok := strings.Cut(s[6:], "-")
	if !ok {
		return 0, 0, bad
	}
	number := func(v string) (int64, error) {
		if v == "" || strings.Trim(v, "0123456789") != "" {
			return 0, bad
		}
		return strconv.ParseInt(v, 10, 64)
	}
	if a == "" {
		last, e := number(b)
		if e != nil || last == 0 {
			return 0, 0, bad
		}
		if last > n {
			last = n
		}
		return n - last, n - 1, nil
	}
	start, e := number(a)
	if e != nil || start >= n {
		return 0, 0, bad
	}
	end := n - 1
	if b != "" {
		end, e = number(b)
		if e != nil || end < start {
			return 0, 0, bad
		}
		if end >= n {
			end = n - 1
		}
	}
	return start, end, nil
}

// matches 判断 ETag 是否命中 If-None-Match 列表（支持 * 与 W/ 弱标记）。
func matches(tag, list string) bool {
	for _, v := range strings.Split(list, ",") {
		v = strings.TrimSpace(v)
		if v == "*" || strings.TrimPrefix(v, "W/") == tag {
			return true
		}
	}
	return false
}

// ServeHTTP 是仓库代理主入口：方法白名单 → 路径校验 → 鉴权 → 并发槽位 →
// Panel 决策轮询（pending/part 指数退避）→ ETag/Last-Modified 缓存协商 →
// Range 收敛 → 受控回源（URL 必须精确等于存储基址）→ SHA-256 全量校验后放行。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", 405)
		return
	}
	f, repo, path, ok := parts(r.URL)
	if !ok {
		problem(w, 404)
		return
	}
	auth := r.Header.Get("Authorization")
	if len(auth) == 0 || len(auth) > 2048 {
		problem(w, 401)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		problem(w, 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
	defer cancel()
	status, e := s.policy.Check(ctx, auth, f, repo)
	if e != nil || status != 200 {
		problem(w, status)
		return
	}
	var d Decision
	for i := 0; ; i++ {
		d, status, e = s.policy.Resolve(ctx, auth, f, repo, path)
		if e != nil || status != 200 {
			problem(w, status)
			return
		}
		if d.State == "ready" || d.State == "transit" {
			break
		}
		if d.State == "part" && r.Method == "GET" && r.Header.Get("Range") == "" && r.Header.Get("If-Modified-Since") == "" && r.Header.Get("If-None-Match") == "" {
			s.streamParts(ctx, w, auth, f, repo, path, d)
			return
		}
		if d.State == "capacity" {
			problem(w, 507)
			return
		}
		if (d.State != "pending" && d.State != "part") || i >= 4 {
			w.Header().Set("Retry-After", "2")
			problem(w, 503)
			return
		}
		select {
		case <-ctx.Done():
			problem(w, 503)
			return
		case <-time.After(250 * time.Millisecond * (1 << i)):
		}
	}
	if !sum.MatchString(d.SHA256) || d.Size < 0 {
		problem(w, 502)
		return
	}
	if d.State == "transit" {
		file, err := transitFile(d)
		if err != nil {
			problem(w, 503)
			return
		}
		file.Close()
	}
	etag := `"` + d.SHA256 + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Accept-Ranges", "bytes")
	mod, me := http.ParseTime(d.Modified)
	if me == nil {
		w.Header().Set("Last-Modified", d.Modified)
	}
	inm := r.Header.Get("If-None-Match")
	if matches(etag, inm) {
		w.WriteHeader(304)
		return
	}
	if ims, e := http.ParseTime(r.Header.Get("If-Modified-Since")); inm == "" && e == nil && me == nil && !mod.After(ims) {
		w.WriteHeader(304)
		return
	}
	start, end := int64(0), d.Size-1
	partial := false
	if raw := r.Header.Get("Range"); raw != "" && (r.Header.Get("If-Range") == "" || r.Header.Get("If-Range") == etag) {
		start, end, e = requestedRange(raw, d.Size)
		if e != nil {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", d.Size))
			problem(w, 416)
			return
		}
		partial = true
	}
	if d.State == "ready" && !validOrigin(d.URL, s.storage) {
		problem(w, 502)
		return
	}
	size := end - start + 1
	status = 200
	if partial {
		status = 206
	}
	contentRange := fmt.Sprintf("bytes %d-%d/%d", start, end, d.Size)
	if r.Method == "HEAD" {
		if partial {
			w.Header().Set("Content-Range", contentRange)
		}
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(status)
		return
	}
	if !partial && directAllowed(r, d, s.storage) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Location", d.URL)
		w.WriteHeader(http.StatusFound)
		return
	}
	response, e := s.openDecision(ctx, d, start, end, partial)
	if e != nil {
		problem(w, 502)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != status || response.ContentLength != size || (partial && response.Header.Get("Content-Range") != contentRange) {
		problem(w, 502)
		return
	}
	if partial {
		w.Header().Set("Content-Range", contentRange)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if size == 0 {
		if d.SHA256 != fmt.Sprintf("%x", sha256.Sum256(nil)) {
			problem(w, 502)
			return
		}
		w.WriteHeader(status)
		return
	}
	// 保留最后一个字节直到完整摘要校验通过，确保无效传输永远不会成功完成。
	h := sha256.New()
	body := io.Reader(response.Body)
	if !partial {
		body = io.TeeReader(response.Body, h)
	}
	w.WriteHeader(status)
	if _, err := io.CopyN(w, body, size-1); err != nil {
		panic(http.ErrAbortHandler)
	}
	var tail [1]byte
	if _, err := io.ReadFull(body, tail[:]); err != nil {
		panic(http.ErrAbortHandler)
	}
	if !partial && hex.EncodeToString(h.Sum(nil)) != d.SHA256 {
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(tail[:])
}
