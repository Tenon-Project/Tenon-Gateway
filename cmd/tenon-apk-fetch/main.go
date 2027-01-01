// tenon-apk-fetch 只实现 apk 固定的 wget 调用形态，不是通用 wget 替代品：
// 必须作为 "wget" 放进每个 apk 专属的私有 PATH 中运行。
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var token = regexp.MustCompile("^(node_|task_)[A-Za-z0-9_-]{43}$")
var segment = regexp.MustCompile("^[A-Za-z0-9_+.~:@-]{1,255}$")
var slug = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var deny = errors.New("invalid scoped repository configuration")

// config 读取受限配置文件：必须是常规文件、≤256 KiB；private 模式还要求
// 权限不含组/其他位（防凭据被同机其他用户读取）。
func config(path string, private bool) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", deny
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 262144 || (private && st.Mode().Perm()&0077 != 0) {
		return "", deny
	}
	b, e := io.ReadAll(io.LimitReader(f, 262145))
	if e != nil || len(b) > 262144 {
		return "", deny
	}
	return string(b), nil
}

// restricted 校验并解析受控仓库 URL：仅 https、无凭据/查询/片段、路径为
// /apk/<repo>/<段…> 且各段符合白名单字符集，防路径穿越与注入。
func restricted(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.EscapedPath() != u.Path || len(u.Path) > 2048 {
		return nil, deny
	}
	p := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(p) < 3 || p[0] != "apk" || !slug.MatchString(p[1]) {
		return nil, deny
	}
	for _, v := range p[2:] {
		if v == "." || v == ".." || !segment.MatchString(v) {
			return nil, deny
		}
	}
	return u, nil
}

// allowed 判断 URL 是否落在 sources 配置的仓库目录内（同主机 + 路径前缀匹配，
// 索引文件名自动剥离后按目录匹配）。
func allowed(u *url.URL, sources string) bool {
	lines := bufio.NewScanner(strings.NewReader(sources))
	for lines.Scan() {
		s := strings.TrimSpace(lines.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		v, e := restricted(s)
		if e != nil || v.Host != u.Host {
			continue
		}
		dir := v.Path
		for _, n := range []string{"/packages.adb", "/Packages.adb", "/APKINDEX.tar.gz"} {
			dir = strings.TrimSuffix(dir, n)
		}
		if u.Path == v.Path || strings.HasPrefix(u.Path, dir+"/") {
			return true
		}
	}
	return false
}

// identity 从 NETRC 内容中解析指定主机的凭据：仅接受 machine/login/password
// 六字段行，且用户名与令牌前缀必须配对（tenon-node↔node_、tenon-session↔task_）。
func identity(data, host string) (string, string, error) {
	for _, line := range strings.Split(data, "\n") {
		v := strings.Fields(line)
		if len(v) == 6 && v[0] == "machine" && v[1] == host && v[2] == "login" && v[4] == "password" && token.MatchString(v[5]) {
			if (v[3] == "tenon-node" && strings.HasPrefix(v[5], "node_")) || (v[3] == "tenon-session" && strings.HasPrefix(v[5], "task_")) {
				return v[3], v[5], nil
			}
		}
	}
	return "", "", deny
}

// run 执行单次受控取件：固定 wget 参数形态校验 → 源白名单 → NETRC 凭据 →
// TLS1.2+（可选自定义 CA）→ 401 时 Basic 重试 → 长度校验后完整拷贝到 stdout。
func run(args []string, out io.Writer) error {
	if len(args) != 6 || args[0] != "-q" || args[1] != "-T" || args[4] != "-O" || args[5] != "-" {
		return deny
	}
	seconds, e := strconv.Atoi(args[2])
	if e != nil || seconds < 0 || seconds > 300 {
		return deny
	}
	if seconds == 0 {
		seconds = 60
	}
	u, e := restricted(args[3])
	if e != nil {
		return e
	}
	src, e := config(os.Getenv("TENON_APK_SOURCES"), false)
	if e != nil || !allowed(u, src) {
		return deny
	}
	data, e := config(os.Getenv("NETRC"), true)
	if e != nil {
		return e
	}
	user, pw, e := identity(data, u.Hostname())
	if e != nil {
		return deny
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if file := os.Getenv("SSL_CERT_FILE"); file != "" {
		ca, e := config(file, false)
		if e != nil {
			return e
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(ca)) {
			return deny
		}
		tc.RootCAs = pool
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: tc, DisableCompression: true, TLSHandshakeTimeout: 8 * time.Second, ResponseHeaderTimeout: time.Duration(seconds) * time.Second}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 15 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequest("GET", u.String(), nil)
	if e != nil {
		return deny
	}
	res, e := client.Do(req)
	if e != nil {
		return errors.New("TLS or repository connection failed")
	}
	if res.StatusCode == 401 && res.Header.Get("WWW-Authenticate") == "Basic realm=\"Tenon\"" {
		res.Body.Close()
		req.SetBasicAuth(user, pw)
		res, e = client.Do(req)
		if e != nil {
			return errors.New("authenticated TLS connection failed")
		}
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("repository returned HTTP %d", res.StatusCode)
	}
	const max = int64(8) << 30
	if res.ContentLength < 0 || res.ContentLength > max {
		return errors.New("invalid artifact length")
	}
	n, e := io.CopyN(out, res.Body, res.ContentLength)
	if e != nil || n != res.ContentLength {
		return errors.New("incomplete artifact")
	}
	return nil
}

// main 以 wget 兼容参数调用 run，失败时输出错误并以非零码退出。
func main() {
	if e := run(os.Args[1:], os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, "Tenon APK:", e)
		os.Exit(1)
	}
}
