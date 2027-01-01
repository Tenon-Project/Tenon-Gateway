// 节点侧服务代理：把已鉴权的 HTTP/SSE/WebSocket 流经本地反向隧道或单跳
// peer relay 派发到在线节点，含 grant 铸造、首帧签名与至多一次目录重查。
package serviceproxy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"tenon/gateway/internal/pki"

	"tenon/gateway/internal/internalrpc"
	"tenon/gateway/internal/tunnel"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

const (
	// serviceProxyOpenMethod 是节点 ServiceProxy/Open 的完整方法名（首帧签名用）。
	serviceProxyOpenMethod = "/tenon.node.v1.ServiceProxy/Open"
	// grantKeyDomain 是 grant 派生密钥的域分隔串（域分离防跨用途复用）。
	grantKeyDomain = "tenon-service-proxy-grant-v1"
	// maxProxyDataFrameBytes 是单个代理数据帧上限（32 KiB）。
	maxProxyDataFrameBytes = 32 * 1024
	// grantTTLSeconds 是节点 grant 有效期（30 秒）。
	grantTTLSeconds = 30
)

// NodeTunnelDirectory 抽象 tunnel.Manager，供本地反向 gRPC 查找与 Redis 归属解析。
type NodeTunnelDirectory interface {
	GatewayID() string
	GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool)
	LookupRouteOwner(ctx context.Context, nodeUUID string) (tunnel.RouteOwner, bool, error)
}

// frameBidiStream 抽象本地节点 ServiceProxy_OpenClient 或单跳 peer Relay 适配器。
type frameBidiStream interface {
	Send(*nodev1.Frame) error
	Recv() (*nodev1.Frame, error)
	CloseSend() error
}

// NodeProxyOptions 配置本地节点反向流与单跳 peer relay 拨号。
type NodeProxyOptions struct {
	GatewayID      string
	InternalSecret string
	Tunnels        NodeTunnelDirectory
	State          *StateStore
	PeerTLSConfig  *tls.Config
	MaxRecvMsgSize int
}

// NodeProxy 把已鉴权的 HTTP/SSE/WebSocket 流本地派发到在线节点，或经单跳 peer relay 转发。
type NodeProxy struct {
	gatewayID      string
	internalSecret string
	tunnels        NodeTunnelDirectory
	state          *StateStore
	peerTLS        *tls.Config
	maxMsgSize     int

	peerMu    sync.Mutex
	peerConns map[string]*grpc.ClientConn
}

// NewNodeProxy 构造 NodeProxy。
func NewNodeProxy(opts NodeProxyOptions) *NodeProxy {
	maxMsg := opts.MaxRecvMsgSize
	if maxMsg <= 0 {
		maxMsg = 32 * 1024 * 1024
	}
	return &NodeProxy{
		gatewayID:      opts.GatewayID,
		internalSecret: opts.InternalSecret,
		tunnels:        opts.Tunnels,
		state:          opts.State,
		peerTLS:        opts.PeerTLSConfig,
		maxMsgSize:     maxMsg,
		peerConns:      make(map[string]*grpc.ClientConn),
	}
}

// Close 关闭缓存的 peer 内部 gRPC 客户端连接。
func (p *NodeProxy) Close() {
	p.peerMu.Lock()
	conns := p.peerConns
	p.peerConns = make(map[string]*grpc.ClientConn)
	p.peerMu.Unlock()
	for _, cc := range conns {
		_ = cc.Close()
	}
}

// MintServiceProxyGrant 签发 30 秒 HMAC-SHA256 grant，与 Node 的 verify_service_proxy_grant 匹配。
func MintServiceProxyGrant(
	nodeSignKey string,
	nodeUUID, requestID, routeID string,
	routeVersion, policyVersion uint64,
	endpointRef string,
	endpointGeneration uint64,
	nodeEpoch string,
	now time.Time,
) ([]byte, error) {
	if nodeSignKey == "" {
		return nil, errors.New("missing node signing key")
	}
	iat := now.Unix()
	payload := map[string]any{
		"aud": strings.ToLower(strings.TrimSpace(nodeUUID)),
		"eg":  endpointGeneration,
		"ep":  endpointRef,
		"epc": nodeEpoch,
		"exp": iat + grantTTLSeconds,
		"iat": iat,
		"pv":  policyVersion,
		"req": requestID,
		"rt":  routeID,
		"rv":  routeVersion,
		"v":   1,
	}
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	b64 := base64.RawURLEncoding.EncodeToString(rawJSON)

	keyMac := hmac.New(sha256.New, []byte(nodeSignKey))
	_, _ = keyMac.Write([]byte(grantKeyDomain))
	grantKey := keyMac.Sum(nil)

	sigMac := hmac.New(sha256.New, grantKey)
	_, _ = sigMac.Write([]byte(b64))
	sigHex := hex.EncodeToString(sigMac.Sum(nil))
	return []byte(b64 + "." + sigHex), nil
}

// SignCriticalFirstFrame 生成与 Node 的 SignatureVerifyInterceptor 匹配的 x-tenon-sign-{ts,nonce,hmac}。
func SignCriticalFirstFrame(nodeSignKey, fullMethod string, firstFrame *nodev1.Frame, now time.Time) ([]byte, [3]string, error) {
	if nodeSignKey == "" {
		return nil, [3]string{}, errors.New("missing node signing key")
	}
	wireBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(firstFrame)
	if err != nil {
		return nil, [3]string{}, err
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, [3]string{}, err
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	nonce := hex.EncodeToString(rnd[:])
	payloadSum := sha512.Sum512(wireBytes)
	payloadHash := hex.EncodeToString(payloadSum[:])
	msg := fmt.Sprintf("%s:%s:%s:%s", fullMethod, ts, nonce, payloadHash)

	mac := hmac.New(sha512.New, []byte(nodeSignKey))
	_, _ = mac.Write([]byte(msg))
	sig := hex.EncodeToString(mac.Sum(nil))
	return wireBytes, [3]string{ts, nonce, sig}, nil
}

// ServeHTTP 把已验证请求经本地节点反向隧道或单跳 peer 网关 relay 转发。
//
// 严格失败语义：
//   - 若 Open 到达节点之前归属已过期（STALE_OWNER），最多重查目录一次。
//   - 一旦 Open 已派发到节点，Ready 丢失或断连后绝不重放；HTTP 头尚未提交时
//     返回带 request_id 的 503，头/101 已发出时直接关闭流。
func (p *NodeProxy) ServeHTTP(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	match *MatchResult,
	requestID string,
	session *SessionRecord,
) {
	if p.tunnels == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "node_tunnel_unavailable", "Node tunnel directory not configured", requestID)
		return
	}
	nodeUUID := strings.ToLower(strings.TrimSpace(match.Endpoint.NodeUUID))
	if nodeUUID == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "node_endpoint_invalid", "Endpoint missing target node_uuid", requestID)
		return
	}

	isUpgrade := isWebSocketUpgrade(r)
	if isUpgrade && !match.Route.SupportsProtocol("websocket") {
		writeJSONError(w, http.StatusForbidden, "websocket_not_enabled", "WebSocket protocol is not enabled on this route", requestID)
		return
	}

	clientIP := extractClientIP(r)
	cleanHeaders := SanitizeUpstreamRequestHeaders(r.Header, match.HostAscii, requestID, clientIP, isUpgrade)
	pbHeaders := make([]*nodev1.Header, 0, len(cleanHeaders))
	for k, vals := range cleanHeaders {
		for _, v := range vals {
			pbHeaders = append(pbHeaders, &nodev1.Header{
				Name:  k,
				Value: []byte(v),
			})
		}
	}

	buildOpenMsg := func(connEpoch string, grant []byte) *nodev1.Open {
		return &nodev1.Open{
			RequestId:          requestID,
			RouteId:            match.Route.ID,
			RouteVersion:       match.Route.Version,
			PolicyVersion:      match.Policy.Version,
			EndpointRef:        match.Endpoint.ID,
			EndpointGeneration: match.Endpoint.Generation,
			NodeEpoch:          connEpoch,
			Grant:              grant,
			Method:             r.Method,
			RelativeUri:        match.RelativeURI,
			Headers:            pbHeaders,
			Upgrade:            isUpgrade,
		}
	}

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	var bidi frameBidiStream
	var readyGen uint64
	opened := false

	// 仅当首次尝试在 Open 之前因 STALE_OWNER / 本地会话缺失失败时，才至多重试 2 次。
	for attempt := 0; attempt < 2; attempt++ {
		owner, found, err := p.tunnels.LookupRouteOwner(streamCtx, nodeUUID)
		if err != nil || !found || owner.GatewayID == "" {
			if sess, cc, ok := p.tunnels.GetReverseClientConn(nodeUUID); ok && sess != nil && cc != nil {
				owner = tunnel.RouteOwner{
					NodeUUID:   nodeUUID,
					GatewayID:  p.gatewayID,
					ConnEpoch:  sess.ConnEpoch,
					OwnerToken: sess.OwnerToken,
				}
			} else {
				writeJSONError(w, http.StatusServiceUnavailable, "node_offline", "Target node is offline", requestID)
				return
			}
		}

		if owner.GatewayID == p.gatewayID {
			sess, revConn, ok := p.tunnels.GetReverseClientConn(nodeUUID)
			if !ok || sess == nil || revConn == nil || (owner.ConnEpoch != "" && sess.ConnEpoch != owner.ConnEpoch) {
				if attempt == 0 {
					continue
				}
				writeJSONError(w, http.StatusServiceUnavailable, "stale_node_owner", "Node connection moved or disconnected", requestID)
				return
			}

			s, firstResp, err := p.openLocalNodeStream(streamCtx, sess, revConn, buildOpenMsg)
			if err != nil {
				// Open 可能已到达节点：绝不重放！
				writeJSONError(w, http.StatusServiceUnavailable, "upstream_outcome_unknown", "Node stream failed before Ready confirmation", requestID)
				return
			}
			if errFrame := firstResp.GetError(); errFrame != nil {
				_ = s.CloseSend()
				if errFrame.Code == nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER && attempt == 0 {
					continue
				}
				writeProxyErrorResponse(w, errFrame.Code, requestID)
				return
			}
			ready := firstResp.GetReady()
			if ready == nil {
				_ = s.CloseSend()
				writeJSONError(w, http.StatusServiceUnavailable, "upstream_outcome_unknown", "Missing Ready confirmation from node", requestID)
				return
			}
			bidi = s
			readyGen = ready.EndpointGeneration
			opened = true
			break
		}

		// 远端归属：经 GatewayRelay.Forward(hop=1) 单跳 relay。
		if owner.RelayGRPCAddr == "" || p.peerTLS == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "peer_gateway_unreachable", "Owner gateway mutually authenticated relay unavailable", requestID)
			return
		}
		rs, firstResp, preOpenErr, err := p.openPeerRelayStream(streamCtx, owner, buildOpenMsg(owner.ConnEpoch, nil), session)
		if err != nil {
			if preOpenErr && attempt == 0 {
				p.evictPeerConn(owner.RelayGRPCAddr, owner.GatewayID)
				continue
			}
			writeJSONError(w, http.StatusServiceUnavailable, "upstream_outcome_unknown", "Peer gateway relay interrupted", requestID)
			return
		}
		if errFrame := firstResp.GetError(); errFrame != nil {
			_ = rs.CloseSend()
			// STALE_OWNER 只由 peer 网关 B 在触碰节点之前发出 -> 安全地重查目录一次。
			if errFrame.Code == nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER && attempt == 0 {
				continue
			}
			writeProxyErrorResponse(w, errFrame.Code, requestID)
			return
		}
		ready := firstResp.GetReady()
		if ready == nil {
			_ = rs.CloseSend()
			writeJSONError(w, http.StatusServiceUnavailable, "upstream_outcome_unknown", "Missing Ready confirmation from peer relay", requestID)
			return
		}
		bidi = rs
		readyGen = ready.EndpointGeneration
		opened = true
		break
	}

	if !opened || bidi == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "stale_node_owner", "Unable to locate live node owner", requestID)
		return
	}
	if readyGen != match.Endpoint.Generation {
		_ = bidi.Send(&nodev1.Frame{
			Kind: &nodev1.Frame_Cancel{
				Cancel: &nodev1.Cancel{Reason: nodev1.CancelReason_CANCEL_REASON_ROUTE_REVOKED},
			},
		})
		_ = bidi.CloseSend()
		writeJSONError(w, http.StatusServiceUnavailable, "stale_endpoint_generation", "Endpoint generation changed", requestID)
		return
	}

	if isUpgrade {
		p.pumpWebSocketUpgrade(streamCtx, cancelStream, w, r, bidi, match, requestID)
		return
	}
	p.pumpHTTPStream(streamCtx, cancelStream, w, r, bidi, match, requestID)
}

// openLocalNodeStream 在本地反向连接上铸造 grant、签名首帧并发送 Open，等待节点首帧响应。
func (p *NodeProxy) openLocalNodeStream(
	ctx context.Context,
	sess *tunnel.NodeSession,
	revConn *grpc.ClientConn,
	buildOpen func(connEpoch string, grant []byte) *nodev1.Open,
) (frameBidiStream, *nodev1.Frame, error) {
	signKey := ""
	if p.state != nil {
		signKey = p.state.NodeSignKey(sess.NodeUUID)
	}
	if signKey == "" {
		return nil, nil, errors.New("node signing key unavailable on gateway")
	}

	now := time.Now().UTC()
	probeOpen := buildOpen(sess.ConnEpoch, nil)
	grant, err := MintServiceProxyGrant(
		signKey,
		sess.NodeUUID,
		probeOpen.RequestId,
		probeOpen.RouteId,
		probeOpen.RouteVersion,
		probeOpen.PolicyVersion,
		probeOpen.EndpointRef,
		probeOpen.EndpointGeneration,
		sess.ConnEpoch,
		now,
	)
	if err != nil {
		return nil, nil, err
	}

	firstFrame := &nodev1.Frame{
		Kind: &nodev1.Frame_Open{
			Open: buildOpen(sess.ConnEpoch, grant),
		},
	}
	_, sigHeaders, err := SignCriticalFirstFrame(signKey, serviceProxyOpenMethod, firstFrame, now)
	if err != nil {
		return nil, nil, err
	}

	outCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		"x-tenon-sign-ts", sigHeaders[0],
		"x-tenon-sign-nonce", sigHeaders[1],
		"x-tenon-sign-hmac", sigHeaders[2],
	))

	client := nodev1.NewServiceProxyClient(revConn)
	stream, err := client.Open(outCtx)
	if err != nil {
		return nil, nil, err
	}
	if err := stream.Send(firstFrame); err != nil {
		_ = stream.CloseSend()
		return nil, nil, err
	}
	resp, err := stream.Recv()
	if err != nil {
		_ = stream.CloseSend()
		return nil, nil, err
	}
	return stream, resp, nil
}

// relayClientAdapter 把节点 Frame 适配到内部 GatewayRelay_ForwardClient 的双向流。
type relayClientAdapter struct {
	stream internalv1.GatewayRelay_ForwardClient
}

func (a *relayClientAdapter) Send(f *nodev1.Frame) error {
	return a.stream.Send(&internalv1.RelayFrame{
		Hop:   1,
		Frame: f,
	})
}

func (a *relayClientAdapter) Recv() (*nodev1.Frame, error) {
	rf, err := a.stream.Recv()
	if err != nil {
		return nil, err
	}
	if rf.GetFrame() == nil {
		return nil, errors.New("empty frame in RelayFrame")
	}
	return rf.GetFrame(), nil
}

func (a *relayClientAdapter) CloseSend() error {
	return a.stream.CloseSend()
}

// openPeerRelayStream 经 mTLS peer 连接发起单跳 relay：携带内部密钥、来源网关头与
// 会话作用域 metadata，发送首帧 Open 并等待首帧响应；preOpenErr 标记失败是否发生在 Open 之前。
func (p *NodeProxy) openPeerRelayStream(
	ctx context.Context,
	owner tunnel.RouteOwner,
	openMsg *nodev1.Open,
	session *SessionRecord,
) (frameBidiStream, *nodev1.Frame, bool, error) {
	cc, err := p.getOrDialPeer(owner.RelayGRPCAddr, owner.GatewayID)
	if err != nil {
		return nil, nil, true, err
	}
	sessionMD, err := relaySessionMetadata(session)
	if err != nil {
		return nil, nil, true, err
	}
	outCtx := metadata.NewOutgoingContext(ctx, metadata.Join(metadata.Pairs(
		internalrpc.HeaderGatewaySecret, p.internalSecret, pki.RelaySourceGatewayHeader, p.gatewayID), sessionMD))
	client := internalv1.NewGatewayRelayClient(cc)
	stream, err := client.Forward(outCtx)
	if err != nil {
		return nil, nil, true, err
	}
	firstRelay := &internalv1.RelayFrame{
		TargetGatewayId: owner.GatewayID,
		NodeUuid:        owner.NodeUUID,
		OwnerToken:      owner.OwnerToken,
		ConnEpoch:       owner.ConnEpoch,
		Hop:             1,
		Frame: &nodev1.Frame{
			Kind: &nodev1.Frame_Open{Open: openMsg},
		},
	}
	if err := stream.Send(firstRelay); err != nil {
		_ = stream.CloseSend()
		return nil, nil, true, err
	}
	firstReply, err := stream.Recv()
	if err != nil {
		_ = stream.CloseSend()
		return nil, nil, false, err
	}
	if firstReply.GetFrame() == nil {
		_ = stream.CloseSend()
		return nil, nil, false, errors.New("empty reply frame from peer relay")
	}
	return &relayClientAdapter{stream: stream}, firstReply.GetFrame(), false, nil
}

// getOrDialPeer 按 gatewayID|addr 缓存并复用 peer mTLS gRPC 连接。
func (p *NodeProxy) getOrDialPeer(addr, gatewayID string) (*grpc.ClientConn, error) {
	p.peerMu.Lock()
	defer p.peerMu.Unlock()
	cacheKey := gatewayID + "|" + addr
	if existing := p.peerConns[cacheKey]; existing != nil {
		return existing, nil
	}
	tlsConfig, err := pki.RelayClientTLS(p.peerTLS, gatewayID)
	if err != nil {
		return nil, err
	}
	creds := credentials.NewTLS(tlsConfig)
	cc, err := grpc.NewClient(
		addr,
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(p.maxMsgSize),
			grpc.MaxCallSendMsgSize(p.maxMsgSize),
		),
	)
	if err != nil {
		return nil, err
	}
	p.peerConns[cacheKey] = cc
	return cc, nil
}

// evictPeerConn 从缓存移除并关闭指定 peer 连接。
func (p *NodeProxy) evictPeerConn(addr, gatewayID string) {
	cacheKey := gatewayID + "|" + addr
	p.peerMu.Lock()
	cc := p.peerConns[cacheKey]
	delete(p.peerConns, cacheKey)
	p.peerMu.Unlock()
	if cc != nil {
		_ = cc.Close()
	}
}

// pumpHTTPStream Ready 确认后并发泵送请求体（≤32 KiB 帧）与响应流（头/数据/尾随/取消）。
func (p *NodeProxy) pumpHTTPStream(
	ctx context.Context,
	cancel context.CancelFunc,
	w http.ResponseWriter,
	r *http.Request,
	bidi frameBidiStream,
	match *MatchResult,
	requestID string,
) {
	sendMu := sync.Mutex{}
	safeSend := func(f *nodev1.Frame) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return bidi.Send(f)
	}

	// Ready 已确认！现在并发流式发送请求体分块（≤32 KiB），同时等待 ResponseHead。
	bodyDone := make(chan error, 1)
	go func() {
		if r.Body != nil {
			buf := make([]byte, maxProxyDataFrameBytes)
			for {
				n, readErr := r.Body.Read(buf)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, buf[:n])
					if sErr := safeSend(&nodev1.Frame{
						Kind: &nodev1.Frame_Data{Data: &nodev1.Data{Payload: chunk}},
					}); sErr != nil {
						bodyDone <- sErr
						return
					}
				}
				if readErr != nil {
					if errors.Is(readErr, io.EOF) {
						break
					}
					_ = safeSend(&nodev1.Frame{
						Kind: &nodev1.Frame_Cancel{
							Cancel: &nodev1.Cancel{Reason: nodev1.CancelReason_CANCEL_REASON_CLIENT_DISCONNECTED},
						},
					})
					bodyDone <- readErr
					return
				}
			}
		}
		bodyDone <- safeSend(&nodev1.Frame{
			Kind: &nodev1.Frame_HalfClose{HalfClose: &nodev1.HalfClose{}},
		})
	}()

	headersSent := false
	flusher, canFlush := w.(http.Flusher)

	defer func() {
		if ctx.Err() != nil {
			_ = safeSend(&nodev1.Frame{
				Kind: &nodev1.Frame_Cancel{
					Cancel: &nodev1.Cancel{Reason: nodev1.CancelReason_CANCEL_REASON_CLIENT_DISCONNECTED},
				},
			})
		}
		_ = bidi.CloseSend()
		cancel()
	}()

	for {
		frame, err := bidi.Recv()
		if err != nil {
			if !headersSent && ctx.Err() == nil {
				writeJSONError(w, http.StatusServiceUnavailable, "upstream_outcome_unknown", "Node stream disconnected before response headers", requestID)
			} else if headersSent {
				// 干净地中止 HTTP 响应流，而不是假装主体已正常结束。
				panicIfAbortSupported(headersSent)
			}
			return
		}

		switch k := frame.Kind.(type) {
		case *nodev1.Frame_ResponseHead:
			if headersSent {
				// 重复响应头是协议违例；中止流而不拼接第二个响应。
				return
			}
			statusCode := int(k.ResponseHead.Status)
			if statusCode < 100 || statusCode > 599 || statusCode == http.StatusSwitchingProtocols {
				writeJSONError(w, http.StatusBadGateway, "protocol_violation", "Invalid upstream HTTP status", requestID)
				return
			}
			tmpHdr := make(http.Header, len(k.ResponseHead.Headers))
			for _, h := range k.ResponseHead.Headers {
				tmpHdr.Add(h.Name, string(h.Value))
			}
			if err := SanitizeUpstreamResponseHeaders(tmpHdr, statusCode, match.HostAscii, requestID); err != nil {
				writeJSONError(w, http.StatusBadGateway, "cross_boundary_redirect_blocked", "Upstream redirect outside route host blocked", requestID)
				return
			}
			for name, vals := range tmpHdr {
				for _, v := range vals {
					w.Header().Add(name, v)
				}
			}
			w.WriteHeader(statusCode)
			headersSent = true
			if canFlush {
				flusher.Flush()
			}

		case *nodev1.Frame_Data:
			if !headersSent {
				writeJSONError(w, http.StatusBadGateway, "protocol_violation", "Received upstream body before response head", requestID)
				return
			}
			if len(k.Data.Payload) > maxProxyDataFrameBytes {
				return
			}
			if len(k.Data.Payload) > 0 {
				if _, wErr := w.Write(k.Data.Payload); wErr != nil {
					return
				}
				if canFlush {
					flusher.Flush()
				}
			}

		case *nodev1.Frame_Trailers:
			if headersSent {
				for _, th := range k.Trailers.Headers {
					w.Header().Add(http.TrailerPrefix+th.Name, string(th.Value))
				}
			}

		case *nodev1.Frame_HalfClose:
			return

		case *nodev1.Frame_Error:
			if !headersSent {
				writeProxyErrorResponse(w, k.Error.Code, requestID)
			}
			return

		case *nodev1.Frame_Cancel:
			if !headersSent {
				writeJSONError(w, http.StatusServiceUnavailable, "stream_cancelled", "Proxy stream cancelled", requestID)
			}
			return
		}
	}
}

// pumpWebSocketUpgrade 处理 WebSocket 升级：等待节点 101 响应头、hijack 客户端连接、
// 回写 101 并双向泵送字节。
func (p *NodeProxy) pumpWebSocketUpgrade(
	ctx context.Context,
	cancel context.CancelFunc,
	w http.ResponseWriter,
	_ *http.Request,
	bidi frameBidiStream,
	match *MatchResult,
	requestID string,
) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "hijack_unsupported", "WebSocket upgrade unsupported", requestID)
		return
	}

	firstResp, err := bidi.Recv()
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "upstream_outcome_unknown", "Node disconnected during WebSocket handshake", requestID)
		return
	}
	if errF := firstResp.GetError(); errF != nil {
		writeProxyErrorResponse(w, errF.Code, requestID)
		return
	}
	head := firstResp.GetResponseHead()
	if head == nil {
		writeJSONError(w, http.StatusBadGateway, "protocol_violation", "Expected ResponseHead during WebSocket upgrade", requestID)
		return
	}

	statusCode := int(head.Status)
	tmpHdr := make(http.Header, len(head.Headers))
	for _, h := range head.Headers {
		tmpHdr.Add(h.Name, string(h.Value))
	}
	_ = SanitizeUpstreamResponseHeaders(tmpHdr, statusCode, match.HostAscii, requestID)

	if statusCode != http.StatusSwitchingProtocols {
		for k, vals := range tmpHdr {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(statusCode)
		for {
			f, rErr := bidi.Recv()
			if rErr != nil || f.GetHalfClose() != nil || f.GetError() != nil || f.GetCancel() != nil {
				break
			}
			if d := f.GetData(); d != nil && len(d.Payload) > 0 {
				_, _ = w.Write(d.Payload)
			}
		}
		return
	}

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	var respBuf strings.Builder
	respBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	for k, vals := range tmpHdr {
		for _, v := range vals {
			respBuf.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
		}
	}
	respBuf.WriteString("\r\n")
	if _, err := io.WriteString(clientConn, respBuf.String()); err != nil {
		return
	}

	sendMu := sync.Mutex{}
	safeSend := func(f *nodev1.Frame) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return bidi.Send(f)
	}

	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		peeked := make([]byte, clientBuf.Reader.Buffered())
		n, _ := clientBuf.Reader.Read(peeked)
		for off := 0; off < n; off += maxProxyDataFrameBytes {
			end := off + maxProxyDataFrameBytes
			if end > n {
				end = n
			}
			_ = safeSend(&nodev1.Frame{Kind: &nodev1.Frame_Data{Data: &nodev1.Data{Payload: peeked[off:end]}}})
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, maxProxyDataFrameBytes)
		for {
			n, rErr := clientConn.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if sErr := safeSend(&nodev1.Frame{
					Kind: &nodev1.Frame_Data{Data: &nodev1.Data{Payload: chunk}},
				}); sErr != nil {
					return
				}
			}
			if rErr != nil {
				_ = safeSend(&nodev1.Frame{Kind: &nodev1.Frame_HalfClose{HalfClose: &nodev1.HalfClose{}}})
				return
			}
		}
	}()

	go func() {
		defer func() { done <- struct{}{} }()
		for {
			f, rErr := bidi.Recv()
			if rErr != nil {
				return
			}
			switch k := f.Kind.(type) {
			case *nodev1.Frame_Data:
				if len(k.Data.Payload) > 0 {
					if _, wErr := clientConn.Write(k.Data.Payload); wErr != nil {
						return
					}
				}
			case *nodev1.Frame_HalfClose, *nodev1.Frame_Cancel, *nodev1.Frame_Error:
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		_ = safeSend(&nodev1.Frame{
			Kind: &nodev1.Frame_Cancel{
				Cancel: &nodev1.Cancel{Reason: nodev1.CancelReason_CANCEL_REASON_CLIENT_DISCONNECTED},
			},
		})
	case <-done:
	}
	_ = bidi.CloseSend()
	cancel()
}

// panicIfAbortSupported 以 http.ErrAbortHandler panic 中止 HTTP 响应。
func panicIfAbortSupported(_ bool) {
	// 标准 net/http 在 panic(http.ErrAbortHandler) 时关闭分块流且不写终止的 0\r\n\r\n。
	panic(http.ErrAbortHandler)
}

// writeProxyErrorResponse 把节点 ProxyErrorCode 映射为统一的 HTTP 错误响应。
func writeProxyErrorResponse(w http.ResponseWriter, code nodev1.ProxyErrorCode, requestID string) {
	switch code {
	case nodev1.ProxyErrorCode_PROXY_ERROR_CODE_QUOTA_EXCEEDED:
		writeJSONError(w, http.StatusTooManyRequests, "quota_exceeded", "Stream concurrency quota exceeded", requestID)
	case nodev1.ProxyErrorCode_PROXY_ERROR_CODE_DIAL_TIMEOUT:
		writeJSONError(w, http.StatusGatewayTimeout, "dial_timeout", "Node local endpoint dial timed out", requestID)
	case nodev1.ProxyErrorCode_PROXY_ERROR_CODE_UPSTREAM_UNREACHABLE:
		writeJSONError(w, http.StatusBadGateway, "upstream_unreachable", "Node local endpoint unreachable", requestID)
	case nodev1.ProxyErrorCode_PROXY_ERROR_CODE_ENDPOINT_NOT_FOUND,
		nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_GENERATION,
		nodev1.ProxyErrorCode_PROXY_ERROR_CODE_STALE_OWNER,
		nodev1.ProxyErrorCode_PROXY_ERROR_CODE_UNSUPPORTED_CAPABILITY:
		writeJSONError(w, http.StatusServiceUnavailable, "endpoint_unavailable", "Target endpoint unavailable or superseded", requestID)
	case nodev1.ProxyErrorCode_PROXY_ERROR_CODE_UNAUTHORIZED_GRANT:
		writeJSONError(w, http.StatusForbidden, "unauthorized_grant", "Node rejected proxy grant", requestID)
	default:
		writeJSONError(w, http.StatusBadGateway, "proxy_protocol_error", "Upstream proxy protocol error", requestID)
	}
}
