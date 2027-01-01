// 服务代理的路由匹配：Host 规范化、路径清洗、最长段前缀路由表与保留票据交换路径。
package serviceproxy

import (
	"errors"
	"net"
	"net/url"
	"sort"
	"strings"
)

const (
	// ReservedExchangeSegment 是禁止到达上游目标的保留凭据交换后缀。
	ReservedExchangeSegment = "/_gateway/exchange"
)

var (
	// ErrInvalidHost 请求 Host 缺失或非法。
	ErrInvalidHost = errors.New("invalid or empty request host")
	// ErrAmbiguousPath 请求路径存在歧义或不安全成分。
	ErrAmbiguousPath = errors.New("ambiguous or unsafe request path")
	// ErrRouteNotFound 没有匹配的路由。
	ErrRouteNotFound = errors.New("no matching gateway route")
	// ErrProtocolDisabled 路由未启用请求的协议。
	ErrProtocolDisabled = errors.New("requested protocol is not enabled on route")
)

// MatchResult 表示解析出的路由条目或保留凭据交换命中。
type MatchResult struct {
	HostAscii   string
	Route       *RouteEntry
	Policy      *PolicyEntry
	Endpoint    *EndpointEntry
	RelativeURI string
	IsExchange  bool
	IsGapBlock  bool
}

// NormalizeHost 把原始 HTTP Host 头转换为去掉端口与尾点的规范小写 ASCII。
func NormalizeHost(rawHost string) (string, error) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return "", ErrInvalidHost
	}
	if strings.ContainsAny(trimmed, " \t\r\n/\\@?#") {
		return "", ErrInvalidHost
	}

	hostPart := trimmed
	if strings.HasPrefix(trimmed, "[") {
		if strings.Contains(trimmed, "]:") {
			h, _, err := net.SplitHostPort(trimmed)
			if err != nil {
				return "", ErrInvalidHost
			}
			hostPart = "[" + h + "]"
		} else if !strings.HasSuffix(trimmed, "]") {
			return "", ErrInvalidHost
		}
	} else if strings.Count(trimmed, ":") == 1 {
		h, p, err := net.SplitHostPort(trimmed)
		if err != nil || p == "" {
			return "", ErrInvalidHost
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return "", ErrInvalidHost
			}
		}
		hostPart = h
	} else if strings.Count(trimmed, ":") > 1 {
		return "", ErrInvalidHost
	}

	lower := strings.ToLower(strings.TrimRight(hostPart, "."))
	if lower == "" || len(lower) > 253 {
		return "", ErrInvalidHost
	}
	for i := 0; i < len(lower); i++ {
		ch := lower[i]
		if ch > 0x7f {
			return "", ErrInvalidHost
		}
		valid := (ch >= 'a' && ch <= 'z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '-' || ch == '[' || ch == ']' || ch == ':'
		if !valid {
			return "", ErrInvalidHost
		}
	}
	if strings.HasPrefix(lower, ".") || strings.Contains(lower, "..") {
		return "", ErrInvalidHost
	}
	return lower, nil
}

// CleanRequestPath 至多解码一次百分号编码，并拒绝歧义分隔符、反斜杠与点段。
func CleanRequestPath(escapedPath string) (string, error) {
	if escapedPath == "" {
		return "/", nil
	}
	if !strings.HasPrefix(escapedPath, "/") {
		return "", ErrAmbiguousPath
	}
	if strings.ContainsAny(escapedPath, "\\\x00\r\n") {
		return "", ErrAmbiguousPath
	}
	if strings.Contains(escapedPath, "//") {
		return "", ErrAmbiguousPath
	}

	lowerEsc := strings.ToLower(escapedPath)
	// 拒绝编码的斜杠、反斜杠或 NUL 字节，避免上游服务器对路径边界产生不同解释。
	if strings.Contains(lowerEsc, "%2f") || strings.Contains(lowerEsc, "%5c") || strings.Contains(lowerEsc, "%00") {
		return "", ErrAmbiguousPath
	}

	decoded, err := url.PathUnescape(escapedPath)
	if err != nil {
		return "", ErrAmbiguousPath
	}
	if strings.ContainsAny(decoded, "\\\x00\r\n") || strings.Contains(decoded, "//") {
		return "", ErrAmbiguousPath
	}

	segments := strings.Split(decoded, "/")
	for idx, seg := range segments {
		if idx == 0 {
			continue
		}
		if seg == "." || seg == ".." {
			return "", ErrAmbiguousPath
		}
	}
	return decoded, nil
}

// ExchangePathForPrefix 计算规范化路由前缀对应的保留一次性票据交换路径。
func ExchangePathForPrefix(pathPrefix string) string {
	norm := normalizeStoredPrefix(pathPrefix)
	if norm == "/" {
		return ReservedExchangeSegment
	}
	return norm + ReservedExchangeSegment
}

// normalizeStoredPrefix 把存储的路径前缀规范化为以 / 开头、无尾随斜杠的形式。
func normalizeStoredPrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

// hasSegmentPrefix 判断清洗后路径是否落在规范化前缀的段边界内（防止 /foo 匹配 /foobar）。
func hasSegmentPrefix(cleanPath, normPrefix string) bool {
	if normPrefix == "/" {
		return strings.HasPrefix(cleanPath, "/")
	}
	if cleanPath == normPrefix {
		return true
	}
	return strings.HasPrefix(cleanPath, normPrefix+"/")
}

// stripRoutePrefix 从原始转义路径中剥掉路由前缀，得到相对上游的 URI（含原始查询串）。
func stripRoutePrefix(escapedPath, cleanPath, normPrefix, rawQuery string) string {
	var relPath string
	if normPrefix == "/" {
		relPath = escapedPath
		if relPath == "" {
			relPath = "/"
		}
	} else if cleanPath == normPrefix {
		relPath = "/"
	} else if strings.HasPrefix(escapedPath, normPrefix+"/") {
		relPath = escapedPath[len(normPrefix):]
	} else if len(cleanPath) > len(normPrefix) {
		relPath = cleanPath[len(normPrefix):]
	} else {
		relPath = "/"
	}
	if !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	if rawQuery != "" {
		return relPath + "?" + rawQuery
	}
	return relPath
}

// Matcher 持有不可变的 host -> 最长前缀路由索引，供无锁请求匹配。
type Matcher struct {
	byHost     map[string][]*RouteEntry
	policies   map[string]*PolicyEntry
	endpoints  map[string]*EndpointEntry
	gapByRoute map[string]bool
	knownHosts map[string]bool
}

// NewMatcher 把冻结 Snapshot 的路由编译为确定性的最长段前缀表。
func NewMatcher(
	routes map[string]*RouteEntry,
	policies map[string]*PolicyEntry,
	endpoints map[string]*EndpointEntry,
	blockedRoutes map[string]string,
) *Matcher {
	byHost := make(map[string][]*RouteEntry)
	knownHosts := make(map[string]bool)
	gapByRoute := make(map[string]bool, len(blockedRoutes))
	for rid := range blockedRoutes {
		gapByRoute[rid] = true
	}

	for _, rt := range routes {
		if rt == nil || rt.HostAscii == "" {
			continue
		}
		host := strings.ToLower(strings.TrimRight(strings.TrimSpace(rt.HostAscii), "."))
		knownHosts[host] = true
		cp := *rt
		cp.HostAscii = host
		cp.PathPrefix = normalizeStoredPrefix(rt.PathPrefix)
		byHost[host] = append(byHost[host], &cp)
	}

	for host, list := range byHost {
		sort.Slice(list, func(i, j int) bool {
			if len(list[i].PathPrefix) != len(list[j].PathPrefix) {
				return len(list[i].PathPrefix) > len(list[j].PathPrefix)
			}
			return list[i].ID < list[j].ID
		})
		byHost[host] = list
	}

	return &Matcher{
		byHost:     byHost,
		policies:   policies,
		endpoints:  endpoints,
		gapByRoute: gapByRoute,
		knownHosts: knownHosts,
	}
}

// Match 把 (rawHost, escapedPath, rawQuery) 解析为绑定的路由或保留交换路径。
func (m *Matcher) Match(rawHost, escapedPath, rawQuery string) (*MatchResult, error) {
	normHost, err := NormalizeHost(rawHost)
	if err != nil {
		return nil, err
	}
	cleanPath, err := CleanRequestPath(escapedPath)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrRouteNotFound
	}

	// 任何以 /_gateway/exchange 结尾的路径绝不转发到上游服务，即使未匹配任何路由。
	isReservedSuffix := cleanPath == ReservedExchangeSegment || strings.HasSuffix(cleanPath, ReservedExchangeSegment)

	candidates := m.byHost[normHost]
	for _, rt := range candidates {
		exPath := ExchangePathForPrefix(rt.PathPrefix)
		if cleanPath == exPath {
			return &MatchResult{
				HostAscii:   normHost,
				Route:       rt,
				Policy:      m.policies[rt.PolicyID],
				Endpoint:    m.endpoints[rt.EndpointID],
				RelativeURI: "/",
				IsExchange:  true,
				IsGapBlock:  m.gapByRoute[rt.ID],
			}, nil
		}
		if hasSegmentPrefix(cleanPath, rt.PathPrefix) {
			if isReservedSuffix {
				return &MatchResult{
					HostAscii:   normHost,
					Route:       rt,
					Policy:      m.policies[rt.PolicyID],
					Endpoint:    m.endpoints[rt.EndpointID],
					RelativeURI: "/",
					IsExchange:  true,
					IsGapBlock:  m.gapByRoute[rt.ID],
				}, nil
			}
			rawEsc := escapedPath
			if rawEsc == "" {
				rawEsc = "/"
			}
			return &MatchResult{
				HostAscii:   normHost,
				Route:       rt,
				Policy:      m.policies[rt.PolicyID],
				Endpoint:    m.endpoints[rt.EndpointID],
				RelativeURI: stripRoutePrefix(rawEsc, cleanPath, rt.PathPrefix, rawQuery),
				IsExchange:  false,
				IsGapBlock:  m.gapByRoute[rt.ID],
			}, nil
		}
	}

	if isReservedSuffix {
		return &MatchResult{
			HostAscii:  normHost,
			IsExchange: true,
		}, nil
	}
	return nil, ErrRouteNotFound
}
