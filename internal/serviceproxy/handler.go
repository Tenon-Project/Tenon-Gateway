// 注册插件服务的网关代理 HTTP 入口：就绪检查、路由匹配、票据交换、鉴权、
// 配额预留、TOCTOU 复查与直连/节点/relay 分发。
package serviceproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// safeRequestIDRe 校验入站 X-Request-Id 是否可安全回显（8-96 位字母数字与 ._-）。
var safeRequestIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{8,96}$`)

// ServerOptions 汇总网关注册服务代理 HTTP 监听器的全部依赖。
type ServerOptions struct {
	GatewayID string
	State     *StateStore
	Auth      *AuthManager
	Streams   *StreamRegistry
	Direct    *DirectTransport
	Node      *NodeProxy
}

// Server 为注册插件服务提供专用内部 HTTP/WebSocket 入口。
type Server struct {
	gatewayID string
	state     *StateStore
	auth      *AuthManager
	streams   *StreamRegistry
	direct    *DirectTransport
	node      *NodeProxy
}

// NewServer 装配完整的注册服务代理 Server，并挂接授权/路由撤销的会话驱逐钩子。
func NewServer(opts ServerOptions) *Server {
	streams := opts.Streams
	if streams == nil {
		streams = NewStreamRegistry(StreamLimits{})
	}
	direct := opts.Direct
	if direct == nil {
		direct = NewDirectTransport(DirectTransportOptions{})
	}
	if opts.State != nil && opts.Auth != nil {
		opts.State.OnGrantRevoked = opts.Auth.EvictSessionsByGrant
		opts.State.OnRouteRevoked = opts.Auth.EvictSessionsByRoute
	}
	return &Server{
		gatewayID: opts.GatewayID,
		state:     opts.State,
		auth:      opts.Auth,
		streams:   streams,
		direct:    direct,
		node:      opts.Node,
	}
}

// ServeHTTP 处理就绪检查、路由匹配、票据交换、鉴权、配额预留与分发。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := resolveRequestID(r)
	w.Header().Set("X-Request-Id", requestID)

	if r.URL.Path == "/_gateway/healthz" {
		s.serveHealthz(w, requestID)
		return
	}

	if s.state == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "replica_not_ready", "Service proxy state store uninitialized", requestID)
		return
	}

	health := s.state.Health()
	snap := s.state.Current()
	if !health.Ready || snap == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "replica_not_ready", "Gateway replica has not completed initial snapshot sync", requestID)
		return
	}

	rawEscPath := r.URL.EscapedPath()
	if rawEscPath == "" {
		rawEscPath = r.URL.Path
	}
	match, err := snap.Matcher.Match(r.Host, rawEscPath, r.URL.RawQuery)
	if err != nil {
		if errors.Is(err, ErrInvalidHost) || errors.Is(err, ErrAmbiguousPath) {
			writeJSONError(w, http.StatusBadRequest, "invalid_request_target", err.Error(), requestID)
			return
		}
		writeJSONError(w, http.StatusNotFound, "route_not_found", "Requested service entry does not exist", requestID)
		return
	}

	// 保留路径 /_gateway/exchange 在任何模式下绝不转发到上游目标。
	if match.IsExchange {
		if s.auth == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "auth_unavailable", "Ticket exchange unavailable", requestID)
			return
		}
		s.auth.Redeem(w, r, match, snap, health, requestID)
		return
	}

	if match.IsGapBlock {
		writeJSONError(w, http.StatusServiceUnavailable, "route_sync_gap", "Route temporarily blocked pending revision gap recovery", requestID)
		return
	}

	now := time.Now().UTC()

	// 第 1 步：鉴权前预检路由/策略/端点状态与中断策略。
	preDecision := CanServe(now, match.Route, match.Policy, match.Endpoint, nil, health)
	if !preDecision.Allowed {
		status := http.StatusServiceUnavailable
		if preDecision.ReasonCode == "lease_or_session_expired" ||
			preDecision.ReasonCode == "policy_disabled" ||
			preDecision.ReasonCode == "endpoint_revoked" ||
			preDecision.ReasonCode == "route_inactive" {
			status = http.StatusNotFound
		}
		writeJSONError(w, status, preDecision.ReasonCode, "Service route unavailable", requestID)
		return
	}

	// 第 2 步：鉴权会话（或 public 访问）并校验 Origin / 授权世代。
	if s.auth == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication manager unavailable", requestID)
		return
	}
	sess, authStatus, authCode := s.auth.Authorize(r.Context(), r, match, snap, health, now)
	if authStatus != 0 {
		if authStatus == http.StatusUnauthorized {
			s.auth.HandleUnauthenticated(w, r, match, health, requestID)
			return
		}
		writeJSONError(w, authStatus, authCode, "Access denied", requestID)
		return
	}

	// 第 3 步：连同会话自身过期再次执行 CanServe（对 R10 宽限 vs 25s 租约/会话截止至关重要！）。
	outageDecision := CanServe(now, match.Route, match.Policy, match.Endpoint, sess, health)
	if !outageDecision.Allowed {
		writeJSONError(w, http.StatusServiceUnavailable, outageDecision.ReasonCode, "Service access terminated by outage/expiry policy", requestID)
		return
	}

	reqCtx := r.Context()
	var cancelDeadline context.CancelFunc
	if !outageDecision.Deadline.IsZero() {
		reqCtx, cancelDeadline = context.WithDeadline(reqCtx, outageDecision.Deadline)
		defer cancelDeadline()
	}
	streamCtx, cancelStream := context.WithCancel(reqCtx)
	defer cancelStream()

	// 第 4 步：登记活跃流并执行并发配额。
	handle, quotaErr := s.streams.Register(StreamRegistration{
		RequestID:          requestID,
		OwnerPluginID:      match.Route.OwnerPluginID,
		PolicyID:           match.Policy.ID,
		PolicyVersion:      match.Policy.Version,
		ResourceID:         match.Route.ResourceID,
		RouteID:            match.Route.ID,
		RouteVersion:       match.Route.Version,
		EndpointID:         match.Endpoint.ID,
		EndpointGeneration: match.Endpoint.Generation,
		NodeUUID:           match.Endpoint.NodeUUID,
		SubjectKey:         sess.SubjectKey,
		UserGrantEpoch:     sess.UserGrantEpoch,
		WildcardGrantEpoch: sess.WildcardGrantEpoch,
		SessionExpiresAt:   sess.ExpiresAt,
		Cancel:             cancelStream,
	})
	if quotaErr != nil {
		writeJSONError(w, http.StatusTooManyRequests, "stream_quota_exceeded", quotaErr.Error(), requestID)
		return
	}
	defer handle.Release()

	// 第 5 步：登记后对照最新 Snapshot 复查，消除「撤销 vs 连接」TOCTOU 竞态！
	latestSnap := s.state.Current()
	if latestSnap == nil ||
		match.Route.Version <= latestSnap.RevokedRoutes[match.Route.ID] ||
		match.Endpoint.Generation <= latestSnap.RevokedEndpoints[match.Endpoint.ID] {
		writeJSONError(w, http.StatusUnauthorized, "route_revoked_during_connect", "Route or endpoint was revoked", requestID)
		return
	}
	if latestPol := latestSnap.Policies[match.Policy.ID]; latestPol == nil || !latestPol.Enabled || latestPol.Version != match.Policy.Version {
		writeJSONError(w, http.StatusUnauthorized, "policy_changed_during_connect", "Policy changed during connection setup", requestID)
		return
	}
	if sess.SubjectKey != "public" {
		userMin, wildMin := latestSnap.MinGrantEpoch(match.Policy.ID, match.Route.ResourceID, sess.SubjectKey)
		if sess.UserGrantEpoch < userMin || sess.WildcardGrantEpoch < wildMin {
			writeJSONError(w, http.StatusUnauthorized, "grant_revoked_during_connect", "Access grant was revoked", requestID)
			return
		}
	}

	latestRt := latestSnap.Routes[match.Route.ID]
	latestEp := latestSnap.Endpoints[match.Endpoint.ID]
	if latestRt == nil || latestEp == nil || latestRt.Version != match.Route.Version ||
		latestRt.EndpointID != match.Endpoint.ID || latestRt.EndpointGeneration != match.Endpoint.Generation ||
		latestEp.Generation != match.Endpoint.Generation || latestSnap.BlockedRoutes[match.Route.ID] != "" ||
		!validSessionForRoute(latestSnap, latestRt, latestSnap.Policies[match.Policy.ID], sess) {
		writeJSONError(w, http.StatusUnauthorized, "route_changed_during_connect", "Route changed during connection setup", requestID)
		return
	}
	latestDecision := CanServe(time.Now(), latestRt, latestSnap.Policies[match.Policy.ID], latestEp, sess, s.state.Health())
	if !latestDecision.Allowed || streamCtx.Err() != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "route_unavailable_during_connect", "Route unavailable during connection setup", requestID)
		return
	}
	if !latestDecision.Deadline.IsZero() {
		var latestCancel context.CancelFunc
		streamCtx, latestCancel = context.WithDeadline(streamCtx, latestDecision.Deadline)
		defer latestCancel()
	}

	// 第 6 步：分发到直连上游或节点反向隧道 / 单跳 peer relay。
	switch strings.ToLower(strings.TrimSpace(match.Endpoint.Transport)) {
	case "direct":
		s.direct.ServeHTTP(streamCtx, w, r, match, requestID)
	case "node":
		if s.node == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "node_proxy_disabled", "Node service proxy unavailable", requestID)
			return
		}
		s.node.ServeHTTP(streamCtx, w, r, match, requestID, sess)
	default:
		writeJSONError(w, http.StatusBadGateway, "unsupported_transport", "Unsupported endpoint transport", requestID)
	}
}

// serveHealthz 输出就绪探测 JSON：未 Ready 返回 503，Ready 时附修订号与活跃流数。
func (s *Server) serveHealthz(w http.ResponseWriter, requestID string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if s.state == nil || !s.state.Health().Ready {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":         false,
			"gateway_id": s.gatewayID,
			"ready":      false,
			"request_id": requestID,
		})
		return
	}
	snap := s.state.Current()
	rev := uint64(0)
	if snap != nil {
		rev = snap.Revision
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":             true,
		"gateway_id":     s.gatewayID,
		"ready":          true,
		"in_outage":      s.state.Health().InOutage,
		"revision":       rev,
		"active_streams": s.streams.ActiveCount(),
		"request_id":     requestID,
	})
}

// ListenAndServe 在 ln 上服务 HTTP/WebSocket 流量，ctx 取消时优雅关闭。
func (s *Server) ListenAndServe(ctx context.Context, ln net.Listener) error {
	httpSrv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	err := httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// resolveRequestID 校验入站 X-Request-Id，非法时生成 gwreq- 前缀的随机 ID。
func resolveRequestID(r *http.Request) string {
	incoming := strings.TrimSpace(r.Header.Get("X-Request-Id"))
	if safeRequestIDRe.MatchString(incoming) {
		return incoming
	}
	return "gwreq-" + newRandomUUID()
}
