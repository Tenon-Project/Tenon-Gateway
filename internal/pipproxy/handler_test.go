package pipproxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakePolicy 是测试用内存策略实现：会话→项目集合→文件→目标地址。
type fakePolicy struct {
	sessions   map[string]*SessionPolicy
	files      map[string]*FileTarget // opaque_id -> target
	filesByPrj map[string][]ProjectFileEntry
	denied     map[string]error
}

func newFakePolicy() *fakePolicy {
	return &fakePolicy{
		sessions:   map[string]*SessionPolicy{},
		files:      map[string]*FileTarget{},
		filesByPrj: map[string][]ProjectFileEntry{},
		denied:     map[string]error{},
	}
}

func (f *fakePolicy) AuthorizeSession(ctx context.Context, auth string) (*SessionPolicy, error) {
	if policy, ok := f.sessions[auth]; ok {
		return policy, nil
	}
	if err, ok := f.denied[auth]; ok {
		return nil, err
	}
	return nil, ErrUnauthorized
}

func (f *fakePolicy) ResolveFile(ctx context.Context, auth string, opaqueID string) (*FileTarget, error) {
	if _, ok := f.sessions[auth]; !ok {
		return nil, ErrUnauthorized
	}
	if target, ok := f.files[opaqueID]; ok {
		return target, nil
	}
	return nil, ErrNotFound
}

// ProjectFiles 实现 ProjectFilesProvider 扩展。
func (f *fakePolicy) ProjectFiles(ctx context.Context, auth, canonical string) ([]ProjectFileEntry, error) {
	return f.filesByPrj[canonical], nil
}

func newTestServer(t *testing.T, policy *fakePolicy) *httptest.Server {
	t.Helper()
	srv := NewServer(ServerConfig{BasePath: "/pip", Provider: policy})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

// fakeResolver 是测试用取件决策实现。
type fakeResolver struct {
	resolutions map[string]*FileResolution
	sessions    map[string]bool // authorization -> allowed
}

func (f *fakeResolver) Resolve(ctx context.Context, auth, opaqueID string) (*FileResolution, error) {
	if !f.sessions[auth] {
		return nil, ErrUnauthorized
	}
	if r, ok := f.resolutions[opaqueID]; ok {
		return r, nil
	}
	return nil, ErrNotFound
}

// newResolverTestServer 构造带 Resolver 的测试服务器（T08 决策链）。
func newResolverTestServer(t *testing.T, policy *fakePolicy, resolver Resolver) *httptest.Server {
	t.Helper()
	srv := NewServer(ServerConfig{BasePath: "/pip", Provider: policy, Resolver: resolver})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func bearer(key string) string { return "Bearer " + key }

// TestRootPageFilteredBySession 校验根页只列授权项目且排序稳定。
func TestRootPageFilteredBySession(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{
		SessionID:   "s1",
		ProjectList: []string{"zeta-pkg", "demo-pkg"},
	}
	ts := newTestServer(t, policy)

	req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/", nil)
	req.Header.Set("Authorization", bearer("s1"))
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("根页请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("根页状态 %d", resp.StatusCode)
	}
	body := readAll(t, resp)
	// 排序稳定：demo-pkg 在 zeta-pkg 前
	if strings.Index(body, "demo-pkg") > strings.Index(body, "zeta-pkg") {
		t.Fatalf("根页未排序: %s", body)
	}
	if strings.Contains(body, "other-pkg") {
		t.Fatalf("根页泄露未授权项目: %s", body)
	}
}

// TestRootPageUnauthorized 校验未授权 401。
func TestRootPageUnauthorized(t *testing.T) {
	ts := newTestServer(t, newFakePolicy())
	req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/", nil)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未授权应 401, got %d", resp.StatusCode)
	}
}

// TestProjectPageCanonicalRedirect 校验 Foo_Bar.baz 归一重定向。
func TestProjectPageCanonicalRedirect(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"foo-bar-baz"}}
	ts := newTestServer(t, policy)

	client := ts.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// 校验跳转保 Authorization（同站跳转默认保留头）
		if req.Header.Get("Authorization") == "" {
			return errors.New("跳转丢失 Authorization")
		}
		return nil
	}
	req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/Foo_Bar.baz/", nil)
	req.Header.Set("Authorization", bearer("s1"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("归一跳转失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("归一后应 200, got %d", resp.StatusCode)
	}
	if !strings.HasSuffix(resp.Request.URL.Path, "/pip/simple/foo-bar-baz/") {
		t.Fatalf("最终路径未归一: %s", resp.Request.URL.Path)
	}
}

// TestProjectPageJSONVsHTMLNegotiation 校验 Accept 协商与 Vary 头。
func TestProjectPageJSONVsHTMLNegotiation(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	policy.filesByPrj["demo-pkg"] = []ProjectFileEntry{
		{
			Filename: "demo_pkg-1.0-py3-none-any.whl",
			Hashes:   map[string]string{"sha256": strings.Repeat("a", 64)},
		},
	}
	ts := newTestServer(t, policy)

	// JSON 优先
	req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/demo-pkg/", nil)
	req.Header.Set("Authorization", bearer("s1"))
	req.Header.Set("Accept", "application/vnd.pypi.simple.v1+json, text/html;q=0.1")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != JSONContentType {
		t.Fatalf("应协商 JSON, got %s", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Vary") != "Accept" {
		t.Fatalf("缺 Vary: Accept")
	}
	var payload struct {
		Files []struct {
			URL string `json:"url"`
		} `json:"files"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("JSON 解析失败: %v", err)
	}
	if len(payload.Files) != 1 || !strings.HasPrefix(payload.Files[0].URL, "/pip/files/") {
		t.Fatalf("文件引用未改写为受控引用: %+v", payload.Files)
	}

	// 通配默认 HTML
	req2, _ := http.NewRequest("GET", ts.URL+"/pip/simple/demo-pkg/", nil)
	req2.Header.Set("Authorization", bearer("s1"))
	req2.Header.Set("Accept", "*/*")
	resp2, err := ts.Client().Do(req2)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.Header.Get("Content-Type") != HTMLContentType {
		t.Fatalf("通配应默认 HTML, got %s", resp2.Header.Get("Content-Type"))
	}
}

// TestNotAcceptable 校验均不接受返回 406。
func TestNotAcceptable(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	ts := newTestServer(t, policy)

	req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/demo-pkg/", nil)
	req.Header.Set("Authorization", bearer("s1"))
	req.Header.Set("Accept", "application/xml")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotAcceptable {
		t.Fatalf("均不接受应 406, got %d", resp.StatusCode)
	}
}

// TestUnknownProject404 校验未知项目 404（不泄露可见性差异）。
func TestUnknownProject404(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	ts := newTestServer(t, policy)

	req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/ghost/", nil)
	req.Header.Set("Authorization", bearer("s1"))
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("未知项目应 404, got %d", resp.StatusCode)
	}
}

// TestFileDownloadDecisionChain 校验 T08 取件决策链：
// 可直连缓存命中 → 302；未命中 → 网关流式转发；未接线 Resolver → 404。
func TestFileDownloadDecisionChain(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	opaque := "ref0001"
	cachedURL, _ := url.Parse("https://s3.internal.example/bucket/x.whl?sig=shortterm")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 回源不得携带执行端会话凭证
		if r.Header.Get("Authorization") != "" {
			t.Errorf("回源请求转发了会话凭证: %v", r.Header.Get("Authorization"))
		}
		if rng := r.Header.Get("Range"); rng != "" {
			w.Header().Set("Content-Range", "bytes 0-3/10")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("part"))
			return
		}
		w.Header().Set("ETag", `"abc"`)
		_, _ = w.Write([]byte("full-content"))
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, _ := url.Parse(upstream.URL)

	resolver := &fakeResolver{
		sessions: map[string]bool{bearer("s1"): true},
		resolutions: map[string]*FileResolution{
			opaque: {
				OpaqueID: opaque, Filename: "x.whl",
				UpstreamTarget: upstreamURL,
				ExpectedSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("full-content"))),
				DirectAllowed:  false,
			},
		},
	}
	ts := newResolverTestServer(t, policy, resolver)
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// 未授权 → 401
	req, _ := http.NewRequest("GET", ts.URL+"/pip/files/"+opaque+"/x.whl", nil)
	resp401, err := client.Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	resp401.Body.Close()
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未授权应 401, got %d", resp401.StatusCode)
	}

	// 不可直连 → 网关流式转发（无缓存）
	req2, _ := http.NewRequest("GET", ts.URL+"/pip/files/"+opaque+"/x.whl", nil)
	req2.Header.Set("Authorization", bearer("s1"))
	respFwd, err := client.Do(req2)
	if err != nil {
		t.Fatalf("转发请求失败: %v", err)
	}
	body := readAll(t, respFwd)
	respFwd.Body.Close()
	if respFwd.StatusCode != http.StatusOK || body != "full-content" {
		t.Fatalf("转发结果异常: %d %q", respFwd.StatusCode, body)
	}
	if respFwd.Header.Get("ETag") != `"abc"` {
		t.Fatalf("ETag 未透传: %q", respFwd.Header.Get("ETag"))
	}

	// Range 转发
	req3, _ := http.NewRequest("GET", ts.URL+"/pip/files/"+opaque+"/x.whl", nil)
	req3.Header.Set("Authorization", bearer("s1"))
	req3.Header.Set("Range", "bytes=0-3")
	respRange, err := client.Do(req3)
	if err != nil {
		t.Fatalf("Range 请求失败: %v", err)
	}
	rangeBody := readAll(t, respRange)
	respRange.Body.Close()
	if respRange.StatusCode != http.StatusPartialContent || rangeBody != "part" {
		t.Fatalf("Range 转发异常: %d %q", respRange.StatusCode, rangeBody)
	}

	// 可直连缓存命中 → 302 短期只读地址
	resolver.resolutions[opaque] = &FileResolution{
		OpaqueID: opaque, Filename: "x.whl",
		CachedTarget: cachedURL, DirectAllowed: true,
	}
	req4, _ := http.NewRequest("GET", ts.URL+"/pip/files/"+opaque+"/x.whl", nil)
	req4.Header.Set("Authorization", bearer("s1"))
	resp302, err := client.Do(req4)
	if err != nil {
		t.Fatalf("跳转请求失败: %v", err)
	}
	resp302.Body.Close()
	if resp302.StatusCode != http.StatusFound {
		t.Fatalf("可直连应 302, got %d", resp302.StatusCode)
	}
	if resp302.Header.Get("Location") != cachedURL.String() {
		t.Fatalf("跳转地址不符: %s", resp302.Header.Get("Location"))
	}
	if resp302.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("跳转必须 no-store: %s", resp302.Header.Get("Cache-Control"))
	}
}

// TestFileDownloadNoResolverIs404 校验未接线 Resolver 时不静默直连。
func TestFileDownloadNoResolverIs404(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	// 无 Resolver：/files/ 返回 404（未就绪，不伪造成功）
	ts := newTestServer(t, policy)
	req, _ := http.NewRequest("GET", ts.URL+"/pip/files/ref/x.whl", nil)
	req.Header.Set("Authorization", bearer("s1"))
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("未接线应 404, got %d", resp.StatusCode)
	}
}

// TestFileDownloadFilenameMismatch 校验路径段文件名与引用表不符 404。
func TestFileDownloadFilenameMismatch(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	resolver := &fakeResolver{
		sessions: map[string]bool{bearer("s1"): true},
		resolutions: map[string]*FileResolution{
			"ref": {OpaqueID: "ref", Filename: "real.whl"},
		},
	}
	ts := newResolverTestServer(t, policy, resolver)
	req, _ := http.NewRequest("GET", ts.URL+"/pip/files/ref/fake.whl", nil)
	req.Header.Set("Authorization", bearer("s1"))
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("文件名不符应 404, got %d", resp.StatusCode)
	}
}

// TestFileRefValidatesEachRequest 校验受控文件引用逐次鉴权与 302。
func TestFileRefValidatesEachRequest(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	target, _ := url.Parse("https://s3.internal.example/bucket/demo_pkg-1.0-py3-none-any.whl?sig=abc")
	opaque := fileOpaqueID("demo-pkg", "demo_pkg-1.0-py3-none-any.whl")
	policy.files[opaque] = &FileTarget{Filename: "demo_pkg-1.0-py3-none-any.whl", Target: target}
	// T06 语义经 Resolver 直通（引用表查询在 Provider，取件在 Resolver）
	resolver := &fakeResolver{
		sessions: map[string]bool{bearer("s1"): true},
		resolutions: map[string]*FileResolution{
			opaque: {
				OpaqueID: opaque, Filename: "demo_pkg-1.0-py3-none-any.whl",
				CachedTarget: target, DirectAllowed: true,
			},
		},
	}
	srv := NewServer(ServerConfig{BasePath: "/pip", Provider: policy, Resolver: resolver})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// 未授权 → 401（逐次校验，非会话缓存）
	req, _ := http.NewRequest("GET", ts.URL+"/pip/files/"+opaque+"/demo_pkg-1.0-py3-none-any.whl", nil)
	resp401, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	resp401.Body.Close()
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未授权文件应 401, got %d", resp401.StatusCode)
	}

	// 授权后 302 到短期地址
	req2, _ := http.NewRequest("GET", ts.URL+"/pip/files/"+opaque+"/demo_pkg-1.0-py3-none-any.whl", nil)
	req2.Header.Set("Authorization", bearer("s1"))
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp302, err := client.Do(req2)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp302.Body.Close()
	if resp302.StatusCode != http.StatusFound {
		t.Fatalf("授权文件应 302, got %d", resp302.StatusCode)
	}
	if resp302.Header.Get("Location") != target.String() {
		t.Fatalf("跳转地址不符: %s", resp302.Header.Get("Location"))
	}
}

// TestMethodNotAllowed 校验非 GET/HEAD 拒绝。
func TestMethodNotAllowed(t *testing.T) {
	ts := newTestServer(t, newFakePolicy())
	req, _ := http.NewRequest("POST", ts.URL+"/pip/simple/", nil)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST 应 405, got %d", resp.StatusCode)
	}
}

// TestSessionIsolationBetweenScopes 校验不同会话（授权域）互不可见。
func TestSessionIsolationBetweenScopes(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"pkg-a"}}
	policy.sessions[bearer("s2")] = &SessionPolicy{SessionID: "s2", ProjectList: []string{"pkg-b"}}
	ts := newTestServer(t, policy)

	cases := []struct {
		session string
		visible string
		hidden  string
	}{
		{bearer("s1"), "pkg-a", "pkg-b"},
		{bearer("s2"), "pkg-b", "pkg-a"},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/", nil)
		req.Header.Set("Authorization", tc.session)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("请求失败: %v", err)
		}
		body := readAll(t, resp)
		resp.Body.Close()
		if !strings.Contains(body, tc.visible) {
			t.Fatalf("会话应可见 %s: %s", tc.visible, body)
		}
		if strings.Contains(body, tc.hidden) {
			t.Fatalf("会话泄露 %s: %s", tc.hidden, body)
		}
	}
}

// TestConcurrencyBudgetExceeded 校验并发预算满时 503（快速失败不排队）。
func TestConcurrencyBudgetExceeded(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo-pkg"}}
	slow := &slowPolicy{inner: policy, entered: make(chan struct{}, 1)}
	srv := NewServer(ServerConfig{BasePath: "/pip", Provider: slow, ConcurrencyLimit: 1})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// 占满预算的长请求：进入策略后挂起，直至释放信号
	release := make(chan struct{})
	slow.hold = release
	reqHold, _ := http.NewRequest("GET", ts.URL+"/pip/simple/", nil)
	reqHold.Header.Set("Authorization", bearer("s1"))
	holdDone := make(chan struct{})
	go func() {
		defer close(holdDone)
		resp, err := ts.Client().Do(reqHold)
		if resp != nil {
			resp.Body.Close()
		}
		if err != nil {
			t.Errorf("hold 请求失败: %v", err)
		}
	}()

	// 等第一个请求进入策略（sem 已被其占用）
	<-slow.entered

	req2, _ := http.NewRequest("GET", ts.URL+"/pip/simple/", nil)
	req2.Header.Set("Authorization", bearer("s1"))
	resp2, err := ts.Client().Do(req2)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("预算满应 503, got %d", resp2.StatusCode)
	}
	// 释放挂起请求并等待其退出（连接归还后再 Close 服务器）
	close(release)
	<-holdDone
}

// slowPolicy 在 AuthorizeSession 内阻塞以模拟慢策略查询。
type slowPolicy struct {
	inner   PolicyProvider
	hold    chan struct{}
	entered chan struct{}
}

func (s *slowPolicy) AuthorizeSession(ctx context.Context, auth string) (*SessionPolicy, error) {
	if s.hold != nil {
		s.entered <- struct{}{}
		<-s.hold
	}
	return s.inner.AuthorizeSession(ctx, auth)
}

func (s *slowPolicy) ResolveFile(ctx context.Context, auth, opaqueID string) (*FileTarget, error) {
	return s.inner.ResolveFile(ctx, auth, opaqueID)
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	buf := &strings.Builder{}
	if _, err := io.Copy(buf, resp.Body); err != nil {
		t.Fatalf("读响应失败: %v", err)
	}
	return buf.String()
}

func TestProjectMetaCharactersRejectedAndConditionalHeadersOnly(t *testing.T) {
	policy := newFakePolicy()
	policy.sessions[bearer("s1")] = &SessionPolicy{SessionID: "s1", ProjectList: []string{"demo"}}
	ts := newTestServer(t, policy)
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, name := range []string{"demo%3Fhidden", "demo%23hash", "demo%3Aport", "demo%2Fforeign", "demo%5Cpath"} {
		req, _ := http.NewRequest("GET", ts.URL+"/pip/simple/"+name+"/", nil)
		req.Header.Set("Authorization", bearer("s1"))
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound || res.Header.Get("Location") != "" {
			t.Fatalf("metacharacter %s: %d", name, res.StatusCode)
		}
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, denied := range []string{"Authorization", "Cookie", "X-Forwarded-For", "X-Arbitrary"} {
			if r.Header.Get(denied) != "" {
				t.Errorf("unexpected forwarded header %s", denied)
			}
		}
		if r.Header.Get("Range") != "bytes=0-3" || r.Header.Get("If-None-Match") != "`etag`" ||
			r.Header.Get("If-Modified-Since") != "Wed, 21 Oct 2015 07:28:00 GMT" {
			t.Errorf("allowed headers lost: %v", r.Header)
		}
		w.Header().Set("Content-Range", "bytes 0-3/10")
		w.Header().Set("Set-Cookie", "secret=must-not-leak")
		w.Header().Set("X-Arbitrary", "must-not-leak")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("part"))
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	opaque := fileOpaqueID("demo", "x.whl")
	resolver := &fakeResolver{sessions: map[string]bool{bearer("s1"): true},
		resolutions: map[string]*FileResolution{opaque: {OpaqueID: opaque, Filename: "x.whl", UpstreamTarget: target}}}
	resolved := newResolverTestServer(t, policy, resolver)
	req, _ := http.NewRequest("GET", resolved.URL+"/pip/files/"+opaque+"/x.whl", nil)
	for key, value := range map[string]string{"Authorization": bearer("s1"), "Range": "bytes=0-3",
		"If-None-Match": "`etag`", "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT",
		"Cookie": "secret=fixture", "X-Forwarded-For": "fake", "X-Arbitrary": "fixture"} {
		req.Header.Set(key, value)
	}
	res, err := resolved.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusPartialContent || readAll(t, res) != "part" ||
		res.Header.Get("Set-Cookie") != "" || res.Header.Get("X-Arbitrary") != "" {
		t.Fatalf("unexpected range result: %d %v", res.StatusCode, res.Header)
	}
}
