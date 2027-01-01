// 直连传输：DNS 钉扎 + CIDR/端口/主机白名单校验的上游反向代理，
// 隔离 Panel 凭据与网关 Cookie，拦截跨边界重定向与保留 Set-Cookie。
package serviceproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrTargetNotAuthorized 直连目标地址或端口不在策略白名单内。
	ErrTargetNotAuthorized = errors.New("direct target address or port is outside policy allowlist")
	// ErrCrossBoundaryRedir 上游重定向跨越路由主机边界。
	ErrCrossBoundaryRedir = errors.New("upstream redirect crosses route host boundary")

	// blockedMetadataPrefixes 禁止直连的元数据/保留网段（云元数据、链路本地、组播等）。
	blockedMetadataPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fd00:ec2::/32"),
	}

	// reservedHostPorts 禁止直连的保留端口（数据库、时序库、网关自身监听端口）。
	reservedHostPorts = map[int]struct{}{
		5432: {}, // PostgreSQL
		6379: {}, // Redis
		6041: {}, // TDengine
		8443: {}, // Gateway mTLS
		9443: {}, // Gateway Internal gRPC / Nginx internal TLS
	}

	// hopByHopHeaders 逐跳头：代理必须剥离，不得转发。
	hopByHopHeaders = map[string]struct{}{
		"connection":          {},
		"keep-alive":          {},
		"proxy-authenticate":  {},
		"proxy-authorization": {},
		"proxy-connection":    {},
		"te":                  {},
		"trailer":             {},
		"transfer-encoding":   {},
		"upgrade":             {},
	}
)

// DirectTransportOptions 配置直连 HTTP/SSE/WebSocket 反向代理传输。
type DirectTransportOptions struct {
	DialTimeout time.Duration
	RootCAs     *x509.CertPool
	Resolver    *net.Resolver
}

// DirectTransport 处理带 DNS 钉扎 CIDR/端口校验与凭据隔离的直连网络代理。
type DirectTransport struct {
	dialTimeout time.Duration
	rootCAs     *x509.CertPool
	resolver    *net.Resolver
}

// NewDirectTransport 构造禁用环境代理的 DirectTransport。
func NewDirectTransport(opts DirectTransportOptions) *DirectTransport {
	dt := opts.DialTimeout
	if dt <= 0 {
		dt = 5 * time.Second
	}
	res := opts.Resolver
	if res == nil {
		res = net.DefaultResolver
	}
	return &DirectTransport{
		dialTimeout: dt,
		rootCAs:     opts.RootCAs,
		resolver:    res,
	}
}

// findTargetRule 在策略中查找绑定名对应的目标规则。
func findTargetRule(policy *PolicyEntry, bindingName string) (*TargetRule, bool) {
	if policy == nil {
		return nil, false
	}
	for i := range policy.TargetRules {
		if policy.TargetRules[i].Binding == bindingName {
			return &policy.TargetRules[i], true
		}
	}
	return nil, false
}

// portMatchesAllowlist 判断端口是否命中白名单（支持单端口与 lo-hi 区间），保留端口一律拒绝。
func portMatchesAllowlist(port int, rawPorts []any) bool {
	if port < 1 || port > 65535 {
		return false
	}
	if _, reserved := reservedHostPorts[port]; reserved {
		return false
	}
	for _, entry := range rawPorts {
		switch v := entry.(type) {
		case float64:
			if int(v) == port {
				return true
			}
		case int:
			if v == port {
				return true
			}
		case string:
			if strings.Contains(v, "-") {
				parts := strings.SplitN(v, "-", 2)
				lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
				hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
				if err1 == nil && err2 == nil && lo >= 1 && hi <= 65535 && port >= lo && port <= hi {
					return true
				}
			} else if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && p == port {
				return true
			}
		}
	}
	return false
}

// ipMatchesCIDRs 判断 IP 是否命中允许 CIDR/单地址，且不在保留网段内。
func ipMatchesCIDRs(addr netip.Addr, rawCIDRs []string) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	for _, blocked := range blockedMetadataPrefixes {
		if blocked.Contains(addr) {
			return false
		}
	}
	for _, raw := range rawCIDRs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(trimmed)
		if err != nil {
			if single, ipErr := netip.ParseAddr(trimmed); ipErr == nil && single.Unmap() == addr {
				return true
			}
			continue
		}
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// hostMatchesAllowed 判断主机名是否命中允许列表（支持 *. 通配后缀）。
func hostMatchesAllowed(hostAscii string, allowedHosts []string) bool {
	if len(allowedHosts) == 0 {
		return true
	}
	for _, raw := range allowedHosts {
		pat := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "."))
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:]
			if strings.HasSuffix(hostAscii, suffix) && len(hostAscii) > len(suffix) {
				return true
			}
		} else if hostAscii == pat {
			return true
		}
	}
	return false
}

// ResolveAndPinDialAddr 解析 endpoint.TargetHost，校验策略 CIDR/端口/主机规则，返回钉扎的 IP:port。
func (t *DirectTransport) ResolveAndPinDialAddr(
	ctx context.Context,
	policy *PolicyEntry,
	endpoint *EndpointEntry,
) (string, error) {
	if policy == nil || endpoint == nil {
		return "", ErrTargetNotAuthorized
	}
	rule, ok := findTargetRule(policy, endpoint.BindingName)
	if !ok || rule.Transport != "direct" {
		return "", ErrTargetNotAuthorized
	}
	port := endpoint.TargetPort
	if !portMatchesAllowlist(port, rule.Ports) {
		return "", ErrTargetNotAuthorized
	}

	host := strings.ToLower(strings.TrimRight(strings.TrimSpace(endpoint.TargetHost), "."))
	if host == "" {
		return "", ErrTargetNotAuthorized
	}

	if parsedIP, err := netip.ParseAddr(host); err == nil {
		if rule.ProofKind == "managed" {
			// 经 host_process supervisor 验证的 managed 本地端点限制为回环/私网地址。
			if !parsedIP.IsLoopback() && !parsedIP.IsPrivate() {
				return "", ErrTargetNotAuthorized
			}
			if len(rule.AllowedCIDRs) > 0 && !ipMatchesCIDRs(parsedIP, rule.AllowedCIDRs) {
				return "", ErrTargetNotAuthorized
			}
		} else if !ipMatchesCIDRs(parsedIP, rule.AllowedCIDRs) {
			return "", ErrTargetNotAuthorized
		}
		return net.JoinHostPort(parsedIP.Unmap().String(), strconv.Itoa(port)), nil
	}

	if !hostMatchesAllowed(host, rule.AllowedHosts) {
		return "", ErrTargetNotAuthorized
	}

	lookupCtx, cancel := context.WithTimeout(ctx, t.dialTimeout)
	defer cancel()
	ipAddrs, err := t.resolver.LookupNetIP(lookupCtx, "ip", host)
	if err != nil || len(ipAddrs) == 0 {
		return "", fmt.Errorf("lookup upstream host: %w", err)
	}

	for _, candidate := range ipAddrs {
		unmapped := candidate.Unmap()
		if ipMatchesCIDRs(unmapped, rule.AllowedCIDRs) {
			return net.JoinHostPort(unmapped.String(), strconv.Itoa(port)), nil
		}
	}
	return "", ErrTargetNotAuthorized
}

// SanitizeUpstreamRequestHeaders 剥离 Panel JWT、网关 Cookie、内部头与逐跳头。
func SanitizeUpstreamRequestHeaders(src http.Header, entryHost, requestID, clientIP string, isUpgrade bool) http.Header {
	dst := make(http.Header, len(src)+4)
	var upgradeProto string

	for name, vals := range src {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" {
			continue
		}
		if strings.HasPrefix(lower, "x-tenon-") || strings.HasPrefix(lower, "x-sm-") || lower == "forwarded" {
			continue
		}
		if lower == "authorization" {
			// 把 Panel Bearer 凭据与上游插件服务隔离。
			continue
		}
		if lower == "upgrade" && isUpgrade && len(vals) > 0 {
			upgradeProto = vals[0]
			continue
		}
		if _, hop := hopByHopHeaders[lower]; hop {
			continue
		}
		if lower == "cookie" {
			cleaned := filterGatewayCookiesFromHeader(vals)
			if len(cleaned) > 0 {
				dst["Cookie"] = cleaned
			}
			continue
		}
		cp := make([]string, 0, len(vals))
		for _, v := range vals {
			if !strings.ContainsAny(v, "\r\n") {
				cp = append(cp, v)
			}
		}
		if len(cp) > 0 {
			dst[http.CanonicalHeaderKey(name)] = cp
		}
	}

	dst.Set("X-Request-Id", requestID)
	dst.Set("X-Forwarded-Host", entryHost)
	dst.Set("X-Forwarded-Proto", "https")
	if clientIP != "" {
		dst.Set("X-Forwarded-For", clientIP)
		dst.Set("X-Real-Ip", clientIP)
	}
	if isUpgrade {
		if upgradeProto == "" {
			upgradeProto = "websocket"
		}
		dst.Set("Connection", "Upgrade")
		dst.Set("Upgrade", upgradeProto)
	}
	return dst
}

// filterGatewayCookiesFromHeader 从 Cookie 头中剔除 _tenon_gw_ 前缀的网关 Cookie。
func filterGatewayCookiesFromHeader(cookieHeaders []string) []string {
	var kept []string
	for _, line := range cookieHeaders {
		for _, part := range strings.Split(line, ";") {
			seg := strings.TrimSpace(part)
			if seg == "" {
				continue
			}
			eq := strings.IndexByte(seg, '=')
			name := seg
			if eq >= 0 {
				name = strings.TrimSpace(seg[:eq])
			}
			if strings.HasPrefix(strings.ToLower(name), "_tenon_gw_") {
				continue
			}
			kept = append(kept, seg)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return []string{strings.Join(kept, "; ")}
}

// SanitizeUpstreamResponseHeaders 拦截保留 Set-Cookie 名称、过宽 Cookie Domain 与跨边界重定向。
func SanitizeUpstreamResponseHeaders(hdr http.Header, statusCode int, entryHost, requestID string) error {
	for name := range hdr {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-tenon-") || strings.HasPrefix(lower, "x-sm-") {
			hdr.Del(name)
		}
	}

	if rawCookies := hdr.Values("Set-Cookie"); len(rawCookies) > 0 {
		hdr.Del("Set-Cookie")
		for _, sc := range rawCookies {
			if isAllowedUpstreamSetCookie(sc, entryHost) {
				hdr.Add("Set-Cookie", sc)
			}
		}
	}

	if statusCode >= 300 && statusCode < 400 {
		if loc := strings.TrimSpace(hdr.Get("Location")); loc != "" {
			if !isAllowedRedirectLocation(loc, entryHost) {
				return ErrCrossBoundaryRedir
			}
		}
	}

	if requestID != "" {
		hdr.Set("X-Request-Id", requestID)
	}
	return nil
}

func isAllowedUpstreamSetCookie(rawSetCookie, entryHost string) bool {
	parts := strings.Split(rawSetCookie, ";")
	if len(parts) == 0 {
		return false
	}
	nameVal := strings.TrimSpace(parts[0])
	eq := strings.IndexByte(nameVal, '=')
	if eq <= 0 {
		return false
	}
	cName := strings.ToLower(strings.TrimSpace(nameVal[:eq]))
	if strings.HasPrefix(cName, "_tenon_gw_") {
		return false
	}
	for _, attr := range parts[1:] {
		kv := strings.SplitN(strings.TrimSpace(attr), "=", 2)
		if strings.EqualFold(kv[0], "domain") {
			if len(kv) != 2 {
				return false
			}
			dom := strings.ToLower(strings.Trim(strings.TrimSpace(kv[1]), "."))
			// 禁止为比入口主机更宽的父域/兄弟域设置 Cookie。
			if dom != "" && dom != entryHost {
				return false
			}
		}
	}
	return true
}

// isAllowedRedirectLocation 判断重定向 Location 是否限于同一路径或同一入口主机。
func isAllowedRedirectLocation(loc, entryHost string) bool {
	if strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") && !strings.Contains(loc, "\\") {
		return true
	}
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	if u.Scheme == "" && u.Host == "" {
		return !strings.HasPrefix(loc, "//") && !strings.Contains(loc, "\\")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	normLocHost, err := NormalizeHost(u.Host)
	if err != nil {
		return false
	}
	return normLocHost == entryHost
}

// ServeHTTP 用钉扎目标 IP 与已验证 SNI 代理直连 HTTP、SSE 或 WebSocket 请求。
func (t *DirectTransport) ServeHTTP(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	match *MatchResult,
	requestID string,
) {
	pinnedAddr, err := t.ResolveAndPinDialAddr(ctx, match.Policy, match.Endpoint)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "target_not_authorized", "Upstream target rejected by gateway policy", requestID)
		return
	}

	if isWebSocketUpgrade(r) {
		if !match.Route.SupportsProtocol("websocket") {
			writeJSONError(w, http.StatusForbidden, "websocket_not_enabled", "WebSocket protocol is not enabled on this route", requestID)
			return
		}
		t.serveWebSocket(ctx, w, r, match, pinnedAddr, requestID)
		return
	}

	scheme := strings.ToLower(strings.TrimSpace(match.Endpoint.Scheme))
	if scheme == "wss" {
		scheme = "https"
	} else if scheme != "https" {
		scheme = "http"
	}

	sniServerName := strings.TrimRight(strings.TrimSpace(match.Endpoint.TargetHost), ".")
	upstreamHostHeader := sniServerName
	if match.Endpoint.TargetPort > 0 && match.Endpoint.TargetPort != 80 && match.Endpoint.TargetPort != 443 {
		upstreamHostHeader = net.JoinHostPort(sniServerName, strconv.Itoa(match.Endpoint.TargetPort))
	}

	dialer := &net.Dialer{Timeout: t.dialTimeout}
	tr := &http.Transport{
		Proxy:             nil, // 显式禁用 ProxyFromEnvironment 绕过
		DisableKeepAlives: true,
		DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dCtx, network, pinnedAddr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         sniServerName,
			InsecureSkipVerify: false,
			RootCAs:            t.rootCAs,
		},
		ResponseHeaderTimeout: 30 * time.Second,
	}

	relURL, err := url.ParseRequestURI(match.RelativeURI)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_relative_uri", "Malformed relative URI", requestID)
		return
	}

	clientIP := extractClientIP(r)
	cleanHeaders := SanitizeUpstreamRequestHeaders(r.Header, match.HostAscii, requestID, clientIP, false)

	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // SSE 与流式响应立即 flush
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = scheme
			pr.Out.URL.Host = upstreamHostHeader
			pr.Out.URL.Path = relURL.Path
			pr.Out.URL.RawPath = relURL.RawPath
			pr.Out.URL.RawQuery = relURL.RawQuery
			pr.Out.Host = upstreamHostHeader
			pr.Out.Header = cleanHeaders
		},
		ModifyResponse: func(resp *http.Response) error {
			return SanitizeUpstreamResponseHeaders(resp.Header, resp.StatusCode, match.HostAscii, requestID)
		},
		ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			if errors.Is(proxyErr, ErrCrossBoundaryRedir) {
				writeJSONError(rw, http.StatusBadGateway, "cross_boundary_redirect_blocked", "Upstream redirect outside route host blocked", requestID)
				return
			}
			if errors.Is(proxyErr, context.Canceled) {
				return
			}
			if errors.Is(proxyErr, context.DeadlineExceeded) {
				writeJSONError(rw, http.StatusGatewayTimeout, "upstream_timeout", "Upstream response timed out", requestID)
				return
			}
			writeJSONError(rw, http.StatusBadGateway, "upstream_unreachable", "Failed to reach upstream target", requestID)
		},
	}

	rp.ServeHTTP(w, r.WithContext(ctx))
}

// serveWebSocket 手写升级握手：钉扎地址拨号（可选 TLS）、101 响应回写、双向字节泵。
func (t *DirectTransport) serveWebSocket(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	match *MatchResult,
	pinnedAddr string,
	requestID string,
) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "hijack_unsupported", "WebSocket upgrade unsupported by response writer", requestID)
		return
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, t.dialTimeout)
	defer cancelDial()
	dialer := &net.Dialer{Timeout: t.dialTimeout}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", pinnedAddr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeJSONError(w, http.StatusGatewayTimeout, "dial_timeout", "Upstream WebSocket connect timed out", requestID)
			return
		}
		writeJSONError(w, http.StatusBadGateway, "upstream_unreachable", "Upstream WebSocket unreachable", requestID)
		return
	}

	upConn := rawConn
	scheme := strings.ToLower(strings.TrimSpace(match.Endpoint.Scheme))
	sniHost := strings.TrimRight(strings.TrimSpace(match.Endpoint.TargetHost), ".")
	if scheme == "https" || scheme == "wss" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         sniHost,
			InsecureSkipVerify: false,
			RootCAs:            t.rootCAs,
		})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			writeJSONError(w, http.StatusBadGateway, "upstream_tls_failed", "Upstream TLS handshake failed", requestID)
			return
		}
		upConn = tlsConn
	}
	defer upConn.Close()

	clientIP := extractClientIP(r)
	cleanHeaders := SanitizeUpstreamRequestHeaders(r.Header, match.HostAscii, requestID, clientIP, true)
	hostHdr := sniHost
	if match.Endpoint.TargetPort > 0 && match.Endpoint.TargetPort != 80 && match.Endpoint.TargetPort != 443 {
		hostHdr = net.JoinHostPort(sniHost, strconv.Itoa(match.Endpoint.TargetPort))
	}

	var reqBuf strings.Builder
	reqBuf.WriteString(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n", match.RelativeURI, hostHdr))
	for k, vals := range cleanHeaders {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			reqBuf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(upConn, reqBuf.String()); err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_write_failed", "Failed to send upgrade handshake", requestID)
		return
	}

	upReader := bufio.NewReaderSize(upConn, 16*1024)
	resp, err := http.ReadResponse(upReader, r)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream_bad_response", "Invalid upstream upgrade response", requestID)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		_ = SanitizeUpstreamResponseHeaders(resp.Header, resp.StatusCode, match.HostAscii, requestID)
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 64*1024))
		return
	}

	_ = SanitizeUpstreamResponseHeaders(resp.Header, resp.StatusCode, match.HostAscii, requestID)
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	var respBuf strings.Builder
	respBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	for k, vals := range resp.Header {
		for _, v := range vals {
			respBuf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	respBuf.WriteString("\r\n")
	if _, err := io.WriteString(clientConn, respBuf.String()); err != nil {
		return
	}

	// 排空两侧随 HTTP 升级头一并读到的缓冲字节。
	if upReader.Buffered() > 0 {
		peeked := make([]byte, upReader.Buffered())
		n, _ := upReader.Read(peeked)
		if n > 0 {
			_, _ = clientConn.Write(peeked[:n])
		}
	}
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		peeked := make([]byte, clientBuf.Reader.Buffered())
		n, _ := clientBuf.Reader.Read(peeked)
		if n > 0 {
			_, _ = upConn.Write(peeked[:n])
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upConn)
		done <- struct{}{}
	}()

	select {
	case <-ctx.Done():
	case <-done:
	}
}

// extractClientIP 取 X-Forwarded-For 首段，否则回退 RemoteAddr 主机部分。
func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
