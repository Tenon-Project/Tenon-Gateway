// 网关侧会话鉴权与票据交换：303 导航意图、跨源 POST 一次性票据核销、
// 路由隔离会话 Cookie 校验，以及中断期 L1 会话缓存。
package serviceproxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// RedisKeyIntentPrefix 导航意图记录 key 前缀（sm:gw:svc:intent:<intent_id>）。
	RedisKeyIntentPrefix = "sm:gw:svc:intent:"
	// RedisKeyTicketPrefix 一次性票据 key 前缀（sm:gw:svc:ticket:<sha256(ticket)>）。
	RedisKeyTicketPrefix = "sm:gw:svc:ticket:"
	// RedisKeySessionPrefix 会话记录 key 前缀（sm:gw:svc:session:<sha256(token)>）。
	RedisKeySessionPrefix = "sm:gw:svc:session:"

	// BindCookieName 浏览器绑定 Cookie 名（核销前校验，核销后清除）。
	BindCookieName = "_tenon_gw_bind"
	// SessionCookiePrefix 会话 Cookie 名前缀（后接路由 ID SHA-256 摘要的前 6 字节十六进制，共 12 字符）。
	SessionCookiePrefix = "_tenon_gw_sess_"

	// IntentTTLSeconds 导航意图有效期（120 秒）。
	IntentTTLSeconds = 120
	// MaxSessionTTLSeconds 会话最长有效期（900 秒）。
	MaxSessionTTLSeconds = 900
	// maxExchangeFormBytes 票据交换表单体上限（16 KiB）。
	maxExchangeFormBytes = 16 * 1024
)

var (
	// atomicRedeemScript 校验一次性票据存在并原子删除它（连同配对的 intent key），
	// 使并发核销请求至多成功一次。
	atomicRedeemScript = redis.NewScript(`
local val = redis.call('GET', KEYS[1])
if not val then
	return nil
end
redis.call('DEL', KEYS[1])
if KEYS[2] and KEYS[2] ~= '' then
	redis.call('DEL', KEYS[2])
end
return val
`)
)

// IntentRecord 对应 Panel 存储在 sm:gw:svc:intent:<intent_id> 下的导航意图 JSON。
type IntentRecord struct {
	IntentID        string `json:"intent_id"`
	RouteID         string `json:"route_id"`
	RouteVersion    uint64 `json:"route_version"`
	HostAscii       string `json:"host_ascii"`
	PathPrefix      string `json:"path_prefix"`
	ReturnPath      string `json:"return_path"`
	BrowserBindHash string `json:"browser_bind_hash"`
	CreatedAtMs     int64  `json:"created_at_ms"`
	ExpiresAtMs     int64  `json:"expires_at_ms"`
}

// TicketRecord 对应 Panel 存储在 sm:gw:svc:ticket:<sha256(ticket)> 下的一次性票据 JSON。
type TicketRecord struct {
	IntentID           string `json:"intent_id"`
	UserID             int64  `json:"user_id"`
	Username           string `json:"username"`
	OwnerPluginID      string `json:"owner_plugin_id"`
	Service            string `json:"service"`
	ResourceID         string `json:"resource_id"`
	RouteID            string `json:"route_id"`
	RouteVersion       uint64 `json:"route_version"`
	PolicyID           string `json:"policy_id"`
	PolicyVersion      uint64 `json:"policy_version"`
	EndpointID         string `json:"endpoint_id"`
	EndpointGeneration uint64 `json:"endpoint_generation"`
	UserGrantEpoch     uint64 `json:"user_grant_epoch"`
	WildcardGrantEpoch uint64 `json:"wildcard_grant_epoch"`
	HostAscii          string `json:"host_ascii"`
	PathPrefix         string `json:"path_prefix"`
	ReturnPath         string `json:"return_path"`
	BrowserBindHash    string `json:"browser_bind_hash"`
	SessionExpiresAtMs int64  `json:"session_expires_at_ms"`
	ExpiresAtMs        int64  `json:"expires_at_ms"`
}

// SessionRecord 表示核销后写入 Redis sm:gw:svc:session:<sha256(token)> 的浏览器会话。
type SessionRecord struct {
	UserID             int64     `json:"user_id"`
	Username           string    `json:"username"`
	SubjectKey         string    `json:"subject_key"`
	OwnerPluginID      string    `json:"owner_plugin_id"`
	Service            string    `json:"service"`
	ResourceID         string    `json:"resource_id"`
	RouteID            string    `json:"route_id"`
	RouteVersion       uint64    `json:"route_version"`
	PolicyID           string    `json:"policy_id"`
	PolicyVersion      uint64    `json:"policy_version"`
	EndpointID         string    `json:"endpoint_id"`
	EndpointGeneration uint64    `json:"endpoint_generation"`
	UserGrantEpoch     uint64    `json:"user_grant_epoch"`
	WildcardGrantEpoch uint64    `json:"wildcard_grant_epoch"`
	HostAscii          string    `json:"host_ascii"`
	PathPrefix         string    `json:"path_prefix"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// AuthOptions 配置网关认证与票据交换管理器。
type AuthOptions struct {
	PanelPublicURL      string
	AllowedPanelOrigins []string
	Redis               redis.UniversalClient
}

// AuthManager 处理 303 导航意图、跨源 POST 票据核销与路由作用域的会话校验。
type AuthManager struct {
	panelPublicURL string
	panelOrigins   map[string]struct{}
	rdb            redis.UniversalClient

	// 已验证的 L1 会话缓存，严格受 SessionRecord.ExpiresAt 约束，仅在控制面/Redis
	// 中断且 CanServe 允许 grace/until_expiry 时使用；授权/路由撤销时立即驱逐。
	cacheMu     sync.RWMutex
	outageCache map[string]SessionRecord
}

// NewAuthManager 构造信任已配置 Panel 源的 AuthManager。
func NewAuthManager(opts AuthOptions) *AuthManager {
	panelURL := strings.TrimRight(strings.TrimSpace(opts.PanelPublicURL), "/")
	origins := make(map[string]struct{})
	if o := extractOrigin(panelURL); o != "" {
		origins[o] = struct{}{}
	}
	for _, raw := range opts.AllowedPanelOrigins {
		if o := extractOrigin(raw); o != "" {
			origins[o] = struct{}{}
		}
	}
	return &AuthManager{
		panelPublicURL: panelURL,
		panelOrigins:   origins,
		rdb:            opts.Redis,
		outageCache:    make(map[string]SessionRecord),
	}
}

// extractOrigin 从 URL 提取小写 scheme://host 形式的 Origin。
func extractOrigin(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(strings.TrimRight(u.Host, "."))
}

// SessionCookieNameForRoute 按路由 ID 派生隔离的 Cookie 名，避免兄弟路径/子域路由冲突。
func SessionCookieNameForRoute(routeID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(routeID)))
	return SessionCookiePrefix + hex.EncodeToString(sum[:6])
}

// sha256Hex 返回输入的 SHA-256 十六进制摘要。
func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// randomTokenURLSafe 生成 URL 安全的随机令牌。
func randomTokenURLSafe(byteLen int) string {
	buf := make([]byte, byteLen)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// isWebSocketUpgrade 判断请求是否为 WebSocket 升级（Upgrade: websocket + Connection: upgrade）。
func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, part := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
			return true
		}
	}
	return false
}

// isHTMLNavigation 判断请求是否为 HTML 导航（GET、非 XHR、Sec-Fetch-Mode 或 Accept 含 HTML）。
func isHTMLNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet || isWebSocketUpgrade(r) {
		return false
	}
	if strings.TrimSpace(r.Header.Get("X-Requested-With")) != "" {
		return false
	}
	secMode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	if secMode != "" {
		return secMode == "navigate" || secMode == "nested-navigate"
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "application/xhtml+xml")
}

// EvictSessionsByRoute 移除属于 routeID <= maxVersion 的缓存 L1 中断会话。
func (a *AuthManager) EvictSessionsByRoute(routeID string, maxVersion uint64) {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	for k, sess := range a.outageCache {
		if sess.RouteID == routeID && (maxVersion == 0 || sess.RouteVersion <= maxVersion) {
			delete(a.outageCache, k)
		}
	}
}

// EvictSessionsByGrant 移除因授权世代提升而失效的缓存 L1 中断会话。
func (a *AuthManager) EvictSessionsByGrant(policyID, resourceID, subjectKey string, newEpoch uint64) {
	a.cacheMu.Lock()
	defer a.cacheMu.Unlock()
	for k, sess := range a.outageCache {
		if sess.PolicyID != policyID {
			continue
		}
		if resourceID != "*" && sess.ResourceID != resourceID {
			continue
		}
		if subjectKey == "*" {
			if sess.WildcardGrantEpoch < newEpoch {
				delete(a.outageCache, k)
			}
		} else if sess.SubjectKey == subjectKey {
			if sess.UserGrantEpoch < newEpoch {
				delete(a.outageCache, k)
			}
		}
	}
}

// HandleUnauthenticated 对 HTML 导航发起 303 意图，对 XHR/API/WebSocket/写请求返回 401。
func (a *AuthManager) HandleUnauthenticated(
	w http.ResponseWriter,
	r *http.Request,
	match *MatchResult,
	health SyncHealth,
	requestID string,
) {
	w.Header().Set("Cache-Control", "no-store")
	if !isHTMLNavigation(r) {
		writeJSONError(w, http.StatusUnauthorized, "gateway_auth_required", "Authentication required", requestID)
		return
	}
	if health.InOutage || !health.Ready || a.rdb == nil || a.panelPublicURL == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "control_plane_outage", "Authorization unavailable during control-plane outage", requestID)
		return
	}

	returnPath := r.URL.EscapedPath()
	if returnPath == "" {
		returnPath = "/"
	}
	if !strings.HasPrefix(returnPath, "/") || strings.HasPrefix(returnPath, "//") || strings.Contains(returnPath, "\\") {
		returnPath = "/"
	}
	if r.URL.RawQuery != "" {
		returnPath += "?" + r.URL.RawQuery
	}

	intentID := randomTokenURLSafe(24)
	bindSecret := randomTokenURLSafe(24)
	bindHash := sha256Hex(bindSecret)
	nowMs := time.Now().UnixMilli()

	rec := IntentRecord{
		IntentID:        intentID,
		RouteID:         match.Route.ID,
		RouteVersion:    match.Route.Version,
		HostAscii:       match.HostAscii,
		PathPrefix:      match.Route.PathPrefix,
		ReturnPath:      returnPath,
		BrowserBindHash: bindHash,
		CreatedAtMs:     nowMs,
		ExpiresAtMs:     nowMs + IntentTTLSeconds*1000,
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "intent_encode_failed", "Failed to create navigation intent", requestID)
		return
	}
	if err := a.rdb.Set(r.Context(), RedisKeyIntentPrefix+intentID, encoded, IntentTTLSeconds*time.Second).Err(); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control_plane_outage", "Authorization store unavailable", requestID)
		return
	}

	exchangePath := ExchangePathForPrefix(match.Route.PathPrefix)
	http.SetCookie(w, &http.Cookie{
		Name:     BindCookieName,
		Value:    bindSecret,
		Path:     exchangePath,
		MaxAge:   IntentTTLSeconds,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})

	redirectTarget := a.panelPublicURL + "/gateway/access?intent_id=" + url.QueryEscape(intentID)
	http.Redirect(w, r, redirectTarget, http.StatusSeeOther)
}

// Redeem 处理 POST /<prefix>/_gateway/exchange：原子消费一次性票据并建立会话 Cookie。
func (a *AuthManager) Redeem(
	w http.ResponseWriter,
	r *http.Request,
	match *MatchResult,
	snap *Snapshot,
	health SyncHealth,
	requestID string,
) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Ticket exchange requires POST", requestID)
		return
	}
	if !health.Ready || health.InOutage || a.rdb == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "control_plane_outage", "Ticket exchange disabled during control-plane outage", requestID)
		return
	}
	// 严格禁止查询串票据。
	if r.URL.RawQuery != "" {
		writeJSONError(w, http.StatusBadRequest, "query_parameters_forbidden", "Ticket exchange forbids URL query parameters", requestID)
		return
	}

	// 在触碰 Redis 之前校验 Origin 与已配置可信 Panel 源一致，防止伪造跨站 POST 烧票据。
	origin := extractOrigin(r.Header.Get("Origin"))
	if origin == "" {
		writeJSONError(w, http.StatusForbidden, "invalid_origin", "Missing or invalid Origin header", requestID)
		return
	}
	if _, ok := a.panelOrigins[origin]; !ok {
		writeJSONError(w, http.StatusForbidden, "untrusted_origin", "Origin is not an authorized Panel origin", requestID)
		return
	}

	// 在消费票据之前校验浏览器绑定 Cookie。
	bindCookie, err := r.Cookie(BindCookieName)
	if err != nil || strings.TrimSpace(bindCookie.Value) == "" {
		writeJSONError(
			w,
			http.StatusUnauthorized,
			"browser_binding_missing",
			"Browser binding cookie missing or blocked; please initiate access again without blocking cookies",
			requestID,
		)
		return
	}
	callerBindHash := sha256Hex(strings.TrimSpace(bindCookie.Value))

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxExchangeFormBytes+1))
	if err != nil || len(bodyBytes) > maxExchangeFormBytes {
		writeJSONError(w, http.StatusBadRequest, "invalid_exchange_form", "Invalid or oversized exchange form body", requestID)
		return
	}
	formVals, err := url.ParseQuery(string(bodyBytes))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_exchange_form", "Malformed form body", requestID)
		return
	}
	for field := range formVals {
		if field != "ticket" && field != "intent_id" {
			writeJSONError(w, http.StatusBadRequest, "unknown_fields", "Exchange form contains unknown fields", requestID)
			return
		}
	}
	if len(formVals["ticket"]) != 1 || len(formVals["intent_id"]) != 1 {
		writeJSONError(w, http.StatusBadRequest, "missing_credentials", "Both ticket and intent_id are required once", requestID)
		return
	}
	ticketPlain := strings.TrimSpace(formVals.Get("ticket"))
	intentID := strings.TrimSpace(formVals.Get("intent_id"))
	if ticketPlain == "" || intentID == "" || len(ticketPlain) > 256 || len(intentID) > 128 {
		writeJSONError(w, http.StatusUnauthorized, "invalid_ticket", "Invalid ticket or intent_id", requestID)
		return
	}

	// 若意图记录仍存在，在烧掉一次性票据之前校验意图绑定；
	// 意图已消费或不匹配时干净拒绝。
	intentRaw, intentErr := a.rdb.Get(r.Context(), RedisKeyIntentPrefix+intentID).Result()
	if intentErr == nil && intentRaw != "" {
		var intentRec IntentRecord
		if json.Unmarshal([]byte(intentRaw), &intentRec) != nil ||
			subtle.ConstantTimeCompare([]byte(intentRec.BrowserBindHash), []byte(callerBindHash)) != 1 ||
			!strings.EqualFold(intentRec.HostAscii, match.HostAscii) {
			writeJSONError(w, http.StatusUnauthorized, "binding_mismatch", "Browser binding or target host mismatch", requestID)
			return
		}
	}

	ticketKey := RedisKeyTicketPrefix + sha256Hex(ticketPlain)
	intentKey := RedisKeyIntentPrefix + intentID
	rawTicketJSON, err := atomicRedeemScript.Run(r.Context(), a.rdb, []string{ticketKey, intentKey}).Text()
	if err != nil || rawTicketJSON == "" {
		writeJSONError(w, http.StatusUnauthorized, "ticket_invalid_or_consumed", "Ticket is invalid, expired, or already redeemed", requestID)
		return
	}

	var ticket TicketRecord
	if err := json.Unmarshal([]byte(rawTicketJSON), &ticket); err != nil {
		writeJSONError(w, http.StatusUnauthorized, "ticket_corrupt", "Invalid ticket payload", requestID)
		return
	}

	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	if ticket.ExpiresAtMs > 0 && ticket.ExpiresAtMs <= nowMs {
		writeJSONError(w, http.StatusUnauthorized, "ticket_expired", "Ticket has expired", requestID)
		return
	}
	if ticket.IntentID != intentID ||
		subtle.ConstantTimeCompare([]byte(ticket.BrowserBindHash), []byte(callerBindHash)) != 1 ||
		!strings.EqualFold(ticket.HostAscii, match.HostAscii) {
		writeJSONError(w, http.StatusUnauthorized, "ticket_binding_mismatch", "Ticket binding mismatch", requestID)
		return
	}

	// 校验本副本上的路由与策略状态：落后副本返回 503（绝不回退到过期目标！）。
	if match.Route == nil || match.Policy == nil || match.Endpoint == nil || match.Route.ID != ticket.RouteID {
		if snap != nil && snap.RevokedRoutes[ticket.RouteID] >= ticket.RouteVersion {
			writeJSONError(w, http.StatusUnauthorized, "route_revoked", "Target route has been revoked", requestID)
			return
		}
		writeJSONError(w, http.StatusServiceUnavailable, "replica_revision_lagging", "Gateway replica has not yet synced this route revision", requestID)
		return
	}
	if match.IsGapBlock {
		writeJSONError(w, http.StatusServiceUnavailable, "route_sync_gap", "Route temporarily blocked pending revision resync", requestID)
		return
	}
	if ticket.RouteVersion > match.Route.Version || ticket.PolicyVersion > match.Policy.Version {
		writeJSONError(w, http.StatusServiceUnavailable, "replica_revision_lagging", "Gateway replica is behind ticket version", requestID)
		return
	}
	if ticket.RouteVersion < match.Route.Version ||
		ticket.PolicyVersion < match.Policy.Version ||
		ticket.EndpointID != match.Endpoint.ID ||
		ticket.EndpointGeneration != match.Endpoint.Generation ||
		!match.Policy.Enabled ||
		match.Endpoint.RevokedAt != nil {
		writeJSONError(w, http.StatusUnauthorized, "stale_ticket_version", "Route or policy version changed since ticket issuance", requestID)
		return
	}

	subjectKey := "user:" + strconv.FormatInt(ticket.UserID, 10)
	userMin, wildMin := snap.MinGrantEpoch(ticket.PolicyID, ticket.ResourceID, subjectKey)
	if ticket.UserGrantEpoch < userMin || ticket.WildcardGrantEpoch < wildMin {
		writeJSONError(w, http.StatusUnauthorized, "grant_revoked", "Access grant was revoked before ticket exchange", requestID)
		return
	}

	// 计算严格会话过期：min(now + 900s, ticket.SessionExpiresAtMs, route.ExpiresAt, endpoint.ExpiresAt)。
	sessExp := now.Add(MaxSessionTTLSeconds * time.Second)
	if ticket.SessionExpiresAtMs > 0 {
		tExp := time.UnixMilli(ticket.SessionExpiresAtMs).UTC()
		if tExp.Before(sessExp) {
			sessExp = tExp
		}
	}
	if match.Route.ExpiresAt != nil && match.Route.ExpiresAt.Before(sessExp) {
		sessExp = *match.Route.ExpiresAt
	}
	if match.Endpoint.ExpiresAt != nil && match.Endpoint.ExpiresAt.Before(sessExp) {
		sessExp = *match.Endpoint.ExpiresAt
	}
	ttl := sessExp.Sub(now)
	if ttl <= 0 {
		writeJSONError(w, http.StatusUnauthorized, "session_window_expired", "Route lease expired", requestID)
		return
	}

	returnPath := ticket.ReturnPath
	if returnPath == "" || !strings.HasPrefix(returnPath, "/") || strings.HasPrefix(returnPath, "//") || strings.Contains(returnPath, "\\") {
		returnPath = match.Route.CookiePath()
	}

	sessToken := randomTokenURLSafe(32)
	sessDigest := sha256Hex(sessToken)
	sessRec := SessionRecord{
		UserID:             ticket.UserID,
		Username:           ticket.Username,
		SubjectKey:         subjectKey,
		OwnerPluginID:      ticket.OwnerPluginID,
		Service:            ticket.Service,
		ResourceID:         ticket.ResourceID,
		RouteID:            ticket.RouteID,
		RouteVersion:       ticket.RouteVersion,
		PolicyID:           ticket.PolicyID,
		PolicyVersion:      ticket.PolicyVersion,
		EndpointID:         ticket.EndpointID,
		EndpointGeneration: ticket.EndpointGeneration,
		UserGrantEpoch:     ticket.UserGrantEpoch,
		WildcardGrantEpoch: ticket.WildcardGrantEpoch,
		HostAscii:          match.HostAscii,
		PathPrefix:         match.Route.PathPrefix,
		ExpiresAt:          sessExp,
	}
	sessBytes, err := json.Marshal(sessRec)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "session_encode_failed", "Failed to create session", requestID)
		return
	}
	if err := a.rdb.Set(r.Context(), RedisKeySessionPrefix+sessDigest, sessBytes, ttl).Err(); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "session_store_unavailable", "Session store unavailable", requestID)
		return
	}
	a.storeOutageCache(sessDigest, sessRec)

	// 清除临时绑定 Cookie，设置隔离的、host-only、路径作用域的会话 Cookie。
	http.SetCookie(w, &http.Cookie{
		Name:     BindCookieName,
		Value:    "",
		Path:     ExchangePathForPrefix(match.Route.PathPrefix),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieNameForRoute(match.Route.ID),
		Value:    sessToken,
		Path:     match.Route.CookiePath(),
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, returnPath, http.StatusSeeOther)
}

// Authorize 校验入站请求的会话（或 public 访问绑定）、Origin、版本与授权世代。
func (a *AuthManager) Authorize(
	ctx context.Context,
	r *http.Request,
	match *MatchResult,
	snap *Snapshot,
	health SyncHealth,
	now time.Time,
) (*SessionRecord, int, string) {
	if match == nil || match.Route == nil || match.Policy == nil || match.Endpoint == nil {
		return nil, http.StatusNotFound, "route_not_found"
	}

	// 带 Origin 头的 WebSocket 升级与状态变更请求必须匹配目标入口主机。
	if rawOrigin := strings.TrimSpace(r.Header.Get("Origin")); rawOrigin != "" {
		if isWebSocketUpgrade(r) || (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions) {
			u, err := url.Parse(rawOrigin)
			if err != nil || u.Host == "" {
				return nil, http.StatusForbidden, "invalid_origin"
			}
			originHost, err := NormalizeHost(u.Host)
			if err != nil || originHost != match.HostAscii {
				return nil, http.StatusForbidden, "cross_origin_denied"
			}
		}
	} else if isWebSocketUpgrade(r) {
		// 浏览器 WebSocket 握手总是带 Origin；WS 升级缺 Origin 时拒绝。
		return nil, http.StatusForbidden, "missing_ws_origin"
	}

	if match.Route.Access == "public" {
		if !match.Policy.AllowPublic {
			return nil, http.StatusForbidden, "public_access_not_approved"
		}
		pubSess := &SessionRecord{
			SubjectKey:         "public",
			OwnerPluginID:      match.Route.OwnerPluginID,
			Service:            match.Route.Service,
			ResourceID:         match.Route.ResourceID,
			RouteID:            match.Route.ID,
			RouteVersion:       match.Route.Version,
			PolicyID:           match.Policy.ID,
			PolicyVersion:      match.Policy.Version,
			EndpointID:         match.Endpoint.ID,
			EndpointGeneration: match.Endpoint.Generation,
			UserGrantEpoch:     1,
			WildcardGrantEpoch: 1,
			HostAscii:          match.HostAscii,
			PathPrefix:         match.Route.PathPrefix,
		}
		if match.Route.ExpiresAt != nil {
			pubSess.ExpiresAt = *match.Route.ExpiresAt
		}
		return pubSess, 0, ""
	}

	cookieName := SessionCookieNameForRoute(match.Route.ID)
	cookie, err := r.Cookie(cookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return nil, http.StatusUnauthorized, "unauthenticated"
	}
	sessDigest := sha256Hex(strings.TrimSpace(cookie.Value))

	sess, found, storeErr := a.lookupSession(ctx, sessDigest, health, now)
	if storeErr != nil {
		return nil, http.StatusServiceUnavailable, "session_store_outage"
	}
	if !found {
		return nil, http.StatusUnauthorized, "session_not_found"
	}

	if !now.Before(sess.ExpiresAt) {
		return nil, http.StatusUnauthorized, "session_expired"
	}
	if sess.RouteID != match.Route.ID || !strings.EqualFold(sess.HostAscii, match.HostAscii) {
		return nil, http.StatusUnauthorized, "session_route_mismatch"
	}
	if sess.RouteVersion > match.Route.Version || sess.PolicyVersion > match.Policy.Version {
		return nil, http.StatusServiceUnavailable, "replica_revision_lagging"
	}
	if sess.RouteVersion != match.Route.Version ||
		sess.PolicyVersion != match.Policy.Version ||
		sess.EndpointID != match.Endpoint.ID ||
		sess.EndpointGeneration != match.Endpoint.Generation {
		return nil, http.StatusUnauthorized, "session_version_stale"
	}

	userMin, wildMin := snap.MinGrantEpoch(match.Policy.ID, match.Route.ResourceID, sess.SubjectKey)
	if sess.UserGrantEpoch < userMin || sess.WildcardGrantEpoch < wildMin {
		return nil, http.StatusUnauthorized, "grant_epoch_revoked"
	}

	return &sess, 0, ""
}

// lookupSession 查会话：Redis 命中则回填 L1；权威未命中（过期/清空）不回退 L1；
// 仅 Redis 不可达且副本处于中断模式时才允许 L1 回退（由 CanServe 执行 deny/grace/until_expiry 裁决）。
func (a *AuthManager) lookupSession(
	ctx context.Context,
	sessDigest string,
	health SyncHealth,
	now time.Time,
) (SessionRecord, bool, error) {
	if a.rdb != nil {
		raw, err := a.rdb.Get(ctx, RedisKeySessionPrefix+sessDigest).Result()
		if err == nil && raw != "" {
			var rec SessionRecord
			if json.Unmarshal([]byte(raw), &rec) == nil {
				a.storeOutageCache(sessDigest, rec)
				return rec, true, nil
			}
			return SessionRecord{}, false, nil
		}
		if errors.Is(err, redis.Nil) {
			// 权威缓存未命中（如会话过期或 Redis 重启被清空）：绝不从 L1 服务！
			a.deleteOutageCache(sessDigest)
			return SessionRecord{}, false, nil
		}
		// Redis 不可达错误：仅当副本已处于中断模式时才允许 L1 回退（CanServe 将执行 deny/grace/until_expiry）。
		if health.InOutage {
			if cached, ok := a.getOutageCache(sessDigest, now); ok {
				return cached, true, nil
			}
		}
		return SessionRecord{}, false, err
	}
	if cached, ok := a.getOutageCache(sessDigest, now); ok {
		return cached, true, nil
	}
	return SessionRecord{}, false, errors.New("redis unavailable")
}

// storeOutageCache 写入 L1 缓存；超过 4096 条时先清理已过期条目。
func (a *AuthManager) storeOutageCache(digest string, rec SessionRecord) {
	a.cacheMu.Lock()
	if len(a.outageCache) > 4096 {
		now := time.Now().UTC()
		for k, v := range a.outageCache {
			if !now.Before(v.ExpiresAt) {
				delete(a.outageCache, k)
			}
		}
	}
	a.outageCache[digest] = rec
	a.cacheMu.Unlock()
}

// getOutageCache 读取未过期的 L1 缓存会话。
func (a *AuthManager) getOutageCache(digest string, now time.Time) (SessionRecord, bool) {
	a.cacheMu.RLock()
	rec, ok := a.outageCache[digest]
	a.cacheMu.RUnlock()
	if !ok || !now.Before(rec.ExpiresAt) {
		return SessionRecord{}, false
	}
	return rec, true
}

// deleteOutageCache 删除 L1 缓存中的指定会话。
func (a *AuthManager) deleteOutageCache(digest string) {
	a.cacheMu.Lock()
	delete(a.outageCache, digest)
	a.cacheMu.Unlock()
}

// writeJSONError 输出统一 JSON 错误结构（status/code/error_code/message/request_id）。
func writeJSONError(w http.ResponseWriter, statusCode int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if requestID != "" {
		w.Header().Set("X-Request-Id", requestID)
	}
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":     0,
		"code":       code,
		"error_code": code,
		"message":    message,
		"request_id": requestID,
	})
}
