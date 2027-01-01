// 跨副本单跳 relay：GatewayRelay gRPC 服务在归属网关本地终结对端转发流，
// 严格校验 hop=1、目标网关、连接世代与归属令牌后才向节点派发 Open。
package serviceproxy

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"tenon/gateway/internal/pki"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

// RelayServerOptions 配置单跳内部 GatewayRelay gRPC 服务。
type RelayServerOptions struct {
	GatewayID string
	Tunnels   NodeTunnelDirectory
	State     *StateStore
	Streams   *StreamRegistry
}

// RelayServer 只在本地反向节点隧道上终结单跳内部 peer 流。
type RelayServer struct {
	internalv1.UnimplementedGatewayRelayServer

	gatewayID string
	tunnels   NodeTunnelDirectory
	state     *StateStore
	streams   *StreamRegistry
}

// NewRelayServer 创建单跳 GatewayRelayServer。
func NewRelayServer(opts RelayServerOptions) *RelayServer {
	return &RelayServer{
		gatewayID: opts.GatewayID,
		tunnels:   opts.Tunnels,
		state:     opts.State,
		streams:   opts.Streams,
	}
}

// Forward 实现 tenon.internal.v1.GatewayRelay/Forward。
//
// 安全不变量：
//   - 调用方内部密钥由 internalrpc.Server 的 streamAuthInterceptor 校验。
//   - 严格强制 hop == 1（禁止多跳转发环）。
//   - 派发 Open 到节点之前校验 target_gateway_id == 自身 GatewayID、本地反向连接存在，
//     且 (ConnEpoch, OwnerToken) 精确相等（否则返回 STALE_OWNER）。
//   - 复查本地 Snapshot 墓碑/版本，并在本地铸造节点作用域的 grant。
func (s *RelayServer) Forward(relayStream grpc.BidiStreamingServer[internalv1.RelayFrame, internalv1.RelayFrame]) error {
	ctx, cancel := context.WithCancel(relayStream.Context())
	defer cancel()

	if err := pki.VerifyRelayCaller(ctx); err != nil {
		return status.Error(codes.PermissionDenied, "relay peer identity not authenticated")
	}

	first, err := relayStream.Recv()
	if err != nil {
		return err
	}
	if first.GetHop() != 1 {
		return status.Error(codes.PermissionDenied, "GatewayRelay only permits hop=1")
	}
	if strings.TrimSpace(first.GetTargetGatewayId()) != s.gatewayID {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER, extractReqID(first))
	}

	openMsg := first.GetFrame().GetOpen()
	if openMsg == nil {
		return status.Error(codes.InvalidArgument, "first RelayFrame must carry Open")
	}
	reqID := openMsg.GetRequestId()
	session, sessionErr := readRelaySession(ctx, time.Now())
	if sessionErr != nil {
		return status.Error(codes.PermissionDenied, "relay session invalid")
	}
	nodeUUID := strings.ToLower(strings.TrimSpace(first.GetNodeUuid()))
	if nodeUUID == "" || s.tunnels == nil {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER, reqID)
	}

	// 校验本地反向会话与归属精确匹配（绝不向其他网关再转发！）。
	sess, revConn, ok := s.tunnels.GetReverseClientConn(nodeUUID)
	if !ok || sess == nil || revConn == nil {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER, reqID)
	}
	if first.GetConnEpoch() == "" || sess.ConnEpoch != first.GetConnEpoch() {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER, reqID)
	}
	if first.GetOwnerToken() == "" || sess.OwnerToken != first.GetOwnerToken() {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER, reqID)
	}

	// 归属方必须掌握精确的存活路由、策略与端点元组。
	// 更新的请求不能证明过期的归属状态是安全的。
	verify := func() (*RouteEntry, *PolicyEntry, OutageDecision, bool) {
		if s.state == nil {
			return nil, nil, OutageDecision{}, false
		}
		snap := s.state.Current()
		if snap == nil || openMsg.RouteVersion <= snap.RevokedRoutes[openMsg.RouteId] ||
			openMsg.EndpointGeneration <= snap.RevokedEndpoints[openMsg.EndpointRef] ||
			snap.BlockedRoutes[openMsg.RouteId] != "" {
			return nil, nil, OutageDecision{}, false
		}
		rt := snap.Routes[openMsg.RouteId]
		if rt == nil || rt.Version != openMsg.RouteVersion || rt.PolicyVersion != openMsg.PolicyVersion ||
			rt.EndpointID != openMsg.EndpointRef || rt.EndpointGeneration != openMsg.EndpointGeneration {
			return nil, nil, OutageDecision{}, false
		}
		pol := snap.Policies[rt.PolicyID]
		ep := snap.Endpoints[rt.EndpointID]
		if pol == nil || ep == nil || pol.Version != rt.PolicyVersion || pol.OwnerPluginID != rt.OwnerPluginID ||
			pol.Service != rt.Service || ep.PolicyID != rt.PolicyID || ep.OwnerPluginID != rt.OwnerPluginID ||
			ep.Service != rt.Service || ep.ResourceID != rt.ResourceID || ep.Transport != "node" ||
			strings.ToLower(strings.TrimSpace(ep.NodeUUID)) != nodeUUID || ep.Generation != rt.EndpointGeneration ||
			ep.ReadinessState != "ready" || (openMsg.Upgrade && !rt.SupportsProtocol("websocket")) ||
			(!openMsg.Upgrade && !rt.SupportsProtocol("http")) {
			return nil, nil, OutageDecision{}, false
		}
		if !validSessionForRoute(snap, rt, pol, session) {
			return nil, nil, OutageDecision{}, false
		}
		decision := CanServe(time.Now(), rt, pol, ep, session, s.state.Health())
		return rt, pol, decision, decision.Allowed
	}
	rt, pol, decision, ok := verify()
	if !ok {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_GENERATION, reqID)
	}
	if !decision.Deadline.IsZero() {
		var deadlineCancel context.CancelFunc
		ctx, deadlineCancel = context.WithDeadline(ctx, decision.Deadline)
		defer deadlineCancel()
	}
	ownerPluginID, policyID, resourceID := rt.OwnerPluginID, pol.ID, rt.ResourceID

	if s.streams != nil {
		handle, qErr := s.streams.Register(StreamRegistration{
			RequestID:          reqID,
			OwnerPluginID:      ownerPluginID,
			PolicyID:           policyID,
			PolicyVersion:      openMsg.PolicyVersion,
			ResourceID:         resourceID,
			RouteID:            openMsg.RouteId,
			RouteVersion:       openMsg.RouteVersion,
			EndpointID:         openMsg.EndpointRef,
			EndpointGeneration: openMsg.EndpointGeneration,
			NodeUUID:           nodeUUID,
			SubjectKey:         session.SubjectKey,
			UserGrantEpoch:     session.UserGrantEpoch,
			WildcardGrantEpoch: session.WildcardGrantEpoch,
			SessionExpiresAt:   session.ExpiresAt,
			Cancel:             cancel,
		})
		if qErr != nil {
			return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_QUOTA_EXCEEDED, reqID)
		}
		defer handle.Release()
	}
	// 登记后复查，防止并发墓碑与 Open 竞态。
	_, _, latestDecision, valid := verify()
	if !valid || ctx.Err() != nil {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_GENERATION, reqID)
	}

	if !latestDecision.Deadline.IsZero() {
		var latestCancel context.CancelFunc
		ctx, latestCancel = context.WithDeadline(ctx, latestDecision.Deadline)
		defer latestCancel()
	}

	signKey := ""
	if s.state != nil {
		signKey = s.state.NodeSignKey(nodeUUID)
	}
	if signKey == "" {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_UNAUTHORIZED_GRANT, reqID)
	}

	now := time.Now().UTC()
	grant, err := MintServiceProxyGrant(
		signKey,
		nodeUUID,
		reqID,
		openMsg.RouteId,
		openMsg.RouteVersion,
		openMsg.PolicyVersion,
		openMsg.EndpointRef,
		openMsg.EndpointGeneration,
		sess.ConnEpoch,
		now,
	)
	if err != nil {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_UNAUTHORIZED_GRANT, reqID)
	}

	clonedOpen := proto.Clone(openMsg).(*nodev1.Open)
	clonedOpen.NodeEpoch = sess.ConnEpoch
	clonedOpen.Grant = grant
	firstNodeFrame := &nodev1.Frame{
		Kind: &nodev1.Frame_Open{Open: clonedOpen},
	}

	_, sigHeaders, err := SignCriticalFirstFrame(signKey, serviceProxyOpenMethod, firstNodeFrame, now)
	if err != nil {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_UNAUTHORIZED_GRANT, reqID)
	}

	outCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		"x-tenon-sign-ts", sigHeaders[0],
		"x-tenon-sign-nonce", sigHeaders[1],
		"x-tenon-sign-hmac", sigHeaders[2],
	))
	nodeClient := nodev1.NewServiceProxyClient(revConn)
	nodeStream, err := nodeClient.Open(outCtx)
	if err != nil {
		return s.sendErrorFrame(relayStream, nodev1.ProxyErrorCode_PROXY_ERROR_CODE_UPSTREAM_UNREACHABLE, reqID)
	}

	if err := nodeStream.Send(firstNodeFrame); err != nil {
		return err
	}

	var sendRelayMu sync.Mutex
	sendRelay := func(f *nodev1.Frame) error {
		sendRelayMu.Lock()
		defer sendRelayMu.Unlock()
		return relayStream.Send(&internalv1.RelayFrame{
			TargetGatewayId: s.gatewayID,
			NodeUuid:        nodeUUID,
			ConnEpoch:       sess.ConnEpoch,
			Hop:             1,
			Frame:           f,
		})
	}

	errCh := make(chan error, 2)

	// 节点 -> 入口网关 A（8 帧有界通道做背压）
	nodeToPeerCh := make(chan *nodev1.Frame, 8)
	var nodeRecvErr error
	go func() {
		defer close(nodeToPeerCh)
		for {
			nf, rErr := nodeStream.Recv()
			if rErr != nil {
				if !errors.Is(rErr, io.EOF) {
					nodeRecvErr = rErr
				}
				return
			}
			select {
			case <-ctx.Done():
				return
			case nodeToPeerCh <- nf:
			}
		}
	}()

	// 在 errCh 上 signaling 完成之前，先排空 nodeToPeerCh 中全部缓冲帧！
	go func() {
		for nf := range nodeToPeerCh {
			if sErr := sendRelay(nf); sErr != nil {
				cancel()
				errCh <- sErr
				return
			}
		}
		errCh <- nodeRecvErr
	}()

	// 入口网关 A -> 节点
	go func() {
		for {
			rf, rErr := relayStream.Recv()
			if rErr != nil {
				_ = nodeStream.CloseSend()
				if !errors.Is(rErr, io.EOF) {
					errCh <- rErr
				}
				return
			}
			if rf.GetHop() != 1 {
				_ = nodeStream.Send(&nodev1.Frame{
					Kind: &nodev1.Frame_Cancel{
						Cancel: &nodev1.Cancel{Reason: nodev1.CancelReason_CANCEL_REASON_CLIENT_DISCONNECTED},
					},
				})
				cancel()
				errCh <- status.Error(codes.PermissionDenied, "invalid hop count on relay stream")
				return
			}
			if rf.GetFrame() == nil {
				continue
			}
			// 禁止在已建立的 relay 流上发送第二个 Open 帧。
			if rf.GetFrame().GetOpen() != nil {
				cancel()
				errCh <- status.Error(codes.InvalidArgument, "duplicate Open frame on relay stream")
				return
			}
			if sErr := nodeStream.Send(rf.GetFrame()); sErr != nil {
				errCh <- sErr
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		// ctx 取消已认证的节点 RPC 并终止上游。
		// relay 发送协程持有 Send 期间不得并发发送 Cancel。
		return status.Error(codes.Canceled, "relay stream cancelled")
	case <-errCh:
		return nil
	}
}

// sendErrorFrame 向 relay 流回送带错误码的 Error 帧。
func (s *RelayServer) sendErrorFrame(
	stream grpc.BidiStreamingServer[internalv1.RelayFrame, internalv1.RelayFrame],
	code nodev1.ProxyErrorCode,
	requestID string,
) error {
	return stream.Send(&internalv1.RelayFrame{
		TargetGatewayId: s.gatewayID,
		Hop:             1,
		Frame: &nodev1.Frame{
			Kind: &nodev1.Frame_Error{
				Error: &nodev1.Error{
					Code:      code,
					RequestId: requestID,
				},
			},
		},
	})
}

// extractReqID 从首帧 Open 中提取 request_id，缺失时返回空串。
func extractReqID(rf *internalv1.RelayFrame) string {
	if rf == nil || rf.GetFrame() == nil || rf.GetFrame().GetOpen() == nil {
		return ""
	}
	return rf.GetFrame().GetOpen().GetRequestId()
}
