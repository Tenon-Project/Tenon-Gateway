// Package tunnel 实现节点 mTLS gRPC 隧道的接入与管理：节点上行连接与反向
// HTTP/2 下行连接的握手绑定、Redis 路由归属登记（claim/refresh/release 三段
// CAS 脚本）、生命周期与异步事件 RPC，并作为 NodeLifecycleService /
// NodeAsyncEventService 的 gRPC server 侧。路由归属以 (gateway_id,
// conn_epoch, owner_token) 三元组做 CAS 校验：刷新与释放必须三字段全匹配，
// 绝不凭旧心跳或旧连接重建归属（fail-closed）；证书吊销会立即联动断开对应
// 节点的全部连接。
package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"tenon/gateway/internal/events"
	"tenon/gateway/internal/pki"
	commonv1 "tenon/gateway/pkg/tenonproto/tenon/common/v1"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
)

const (
	// ReversePreface 标识 mTLS 监听端口上的反向 HTTP/2 下行连接（预检前缀）。
	ReversePreface = "TENON-REV-H2\n"

	// maxReverseHeaderBytes 限制反向连接头部（前缀 + epoch 行）最大字节数，防头部洪泛。
	maxReverseHeaderBytes = 256
	// reverseReadTimeout 读取反向连接预检头部与 epoch 行的超时。
	reverseReadTimeout = 5 * time.Second
	// tlsHandshakeTimeout mTLS 握手超时。
	tlsHandshakeTimeout = 10 * time.Second

	// RedisKeyRoutePrefix 节点路由归属哈希 key 前缀（sm:gw:route:<node_uuid>）。
	RedisKeyRoutePrefix = "sm:gw:route:"
	// RedisKeyInstancePrefix 网关副本实例登记 key 前缀（sm:gw:instance:<gateway_id>）。
	RedisKeyInstancePrefix = "sm:gw:instance:"
	// RedisKeyInitConfigPrefix 节点初始化配置 key 前缀（sm:gw:init_config:<node_uuid>）。
	RedisKeyInitConfigPrefix = "sm:gw:init_config:"
	// RedisKeyConfigStalePrefix 节点配置过期标记 key 前缀（sm:gw:config_stale:<node_uuid>）。
	RedisKeyConfigStalePrefix = "sm:gw:config_stale:"
)

var (
	// claimRouteScript 原子校验 owner_token 与连接建立时一致（未被其他握手改写）后，
	// 才以新的 (gateway_id, conn_epoch, owner_token, TTL) 声明路由归属。
	claimRouteScript = redis.NewScript(`
local cur_owner = redis.call('HGET', KEYS[1], 'owner_token')
if not cur_owner then
	cur_owner = ''
end
if cur_owner ~= ARGV[1] then
	return 0
end
redis.call('HSET', KEYS[1],
	'gateway_id', ARGV[2],
	'internal_grpc_addr', ARGV[3],
	'connected_at', ARGV[4],
	'conn_epoch', ARGV[5],
	'owner_token', ARGV[6],
	'last_heartbeat_ms', ARGV[7],
	'relay_grpc_addr', ARGV[9]
)
redis.call('PEXPIRE', KEYS[1], ARGV[8])
return 1
`)

	// refreshRouteScript 仅在 key 存在且 gateway_id、conn_epoch、owner_token 三个归属字段
	// 全部相等时原子刷新 TTL 与心跳时间戳；绝不重建因 Redis 重启/数据丢失而消失的路由。
	refreshRouteScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 0 then
	return 0
end
local gw = redis.call('HGET', KEYS[1], 'gateway_id')
local ep = redis.call('HGET', KEYS[1], 'conn_epoch')
local tok = redis.call('HGET', KEYS[1], 'owner_token')
if gw ~= ARGV[1] or ep ~= ARGV[2] or tok ~= ARGV[3] then
	return 0
end
redis.call('HSET', KEYS[1],
	'last_heartbeat_ms', ARGV[4],
	'internal_grpc_addr', ARGV[5],
	'relay_grpc_addr', ARGV[7]
)
redis.call('PEXPIRE', KEYS[1], ARGV[6])
return 1
`)

	// releaseRouteScript 仅在 (gateway_id, conn_epoch, owner_token) 三字段全匹配时原子删除路由。
	releaseRouteScript = redis.NewScript(`
local gw = redis.call('HGET', KEYS[1], 'gateway_id')
local ep = redis.call('HGET', KEYS[1], 'conn_epoch')
local tok = redis.call('HGET', KEYS[1], 'owner_token')
if gw == ARGV[1] and ep == ARGV[2] and tok == ARGV[3] then
	return redis.call('DEL', KEYS[1])
end
return 0
`)
)

// RouteOwner 是某个已连接节点在 Redis 路由目录中的权威归属记录。
type RouteOwner struct {
	NodeUUID         string
	GatewayID        string
	InternalGRPCAddr string
	RelayGRPCAddr    string
	ConnEpoch        string
	OwnerToken       string
}

// Options 是 tunnel Manager 的配置。
type Options struct {
	GatewayID             string
	InternalAdvertiseAddr string
	RelayAdvertiseAddr    string
	PanelInternalURL      string
	InternalSecret        string
	// RouteTTL Redis 路由键 TTL，心跳续期窗口；≤0 时默认 90 秒。
	RouteTTL       time.Duration
	MaxRecvMsgSize int
	Redis          redis.Cmdable
	Events         *events.Publisher
	// Verifier 提供节点 mTLS 证书校验与吊销列表；ServeListener 必需。
	Verifier   *pki.Verifier
	HTTPClient *http.Client
	// OnPresenceChange 节点上下线回调（如实时总线广播），在归属清理后调用。
	OnPresenceChange func(ctx context.Context, nodeUUID string, online bool)
}

// NodeSession 表示一个已连接节点的上行连接与可选的反向下行连接状态。
type NodeSession struct {
	NodeUUID string
	// ConnEpoch 本次连接的世代标识，参与路由归属 CAS。
	ConnEpoch string
	// OwnerToken 本次连接独占的归属令牌，参与路由归属 CAS。
	OwnerToken string
	// UplinkConnID 当前上行 gRPC 连接 ID；旧连接的心跳会被拒绝。
	UplinkConnID    string
	CertSerial      string
	RemoteAddr      string
	ConnectedAtMs   int64
	ProtocolVersion uint32

	// mu 保护 revConn / revUnderlying 的读写；lastHeartbeat 与 activeStreams 用原子变量。
	mu            sync.RWMutex
	revConn       *grpc.ClientConn
	revUnderlying io.Closer
	lastHeartbeat atomic.Int64
	activeStreams atomic.Int32
}

// ReverseConn 返回本会话当前绑定的反向 gRPC ClientConn，未绑定时返回 nil。
func (s *NodeSession) ReverseConn() *grpc.ClientConn {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	cc := s.revConn
	s.mu.RUnlock()
	return cc
}

// AddActiveStreams 增减活跃流/RPC 计数，用于遥测与统计上报。
func (s *NodeSession) AddActiveStreams(delta int32) int32 {
	if s == nil {
		return 0
	}
	return s.activeStreams.Add(delta)
}

// Manager 管理双 HTTP/2 mTLS 隧道（上行 + 反向）、Redis 路由登记，并实现
// NodeLifecycleService 与 NodeAsyncEventService 的 gRPC server 侧。
type Manager struct {
	gatewayv1.UnimplementedNodeLifecycleServiceServer
	gatewayv1.UnimplementedNodeAsyncEventServiceServer

	opts       Options
	httpClient *http.Client
	epochSeq   atomic.Uint64
	connSeq    atomic.Uint64

	mu                  sync.RWMutex
	sessions            map[string]*NodeSession
	connsByNode         map[string]map[string]io.Closer
	connsBySerial       map[string]map[string]io.Closer
	observedOwnerByConn map[string]string
}

// NewManager 构造 tunnel Manager；RouteTTL、MaxRecvMsgSize、HTTPClient 缺省时回填默认值。
func NewManager(opts Options) *Manager {
	if opts.RouteTTL <= 0 {
		opts.RouteTTL = 90 * time.Second
	}
	if opts.MaxRecvMsgSize <= 0 {
		opts.MaxRecvMsgSize = 32 * 1024 * 1024
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &Manager{
		opts:                opts,
		httpClient:          hc,
		sessions:            make(map[string]*NodeSession),
		connsByNode:         make(map[string]map[string]io.Closer),
		connsBySerial:       make(map[string]map[string]io.Closer),
		observedOwnerByConn: make(map[string]string),
	}
}

// ServeListener 在 rawLn 上接受 mTLS 连接，并按预检前缀把反向 HTTP/2 下行连接
// （"TENON-REV-H2\n<conn_epoch>\n"）与标准 gRPC 上行连接分流；上行连接交给
// grpcSrv 处理，ctx 取消或监听关闭时返回。
func (m *Manager) ServeListener(ctx context.Context, rawLn net.Listener, grpcSrv *grpc.Server) error {
	if m.opts.Verifier == nil {
		return errors.New("pki verifier is required")
	}
	tlsCfg := m.opts.Verifier.TLSConfig()
	chanLn := newChanListener(rawLn.Addr())

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- grpcSrv.Serve(chanLn)
	}()

	var wg sync.WaitGroup
	defer func() {
		_ = chanLn.Close()
		wg.Wait()
	}()

	go func() {
		<-ctx.Done()
		_ = rawLn.Close()
		_ = chanLn.Close()
	}()

	for {
		rawConn, err := rawLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				select {
				case sErr := <-serveErrCh:
					if errors.Is(sErr, net.ErrClosed) {
						return nil
					}
					return sErr
				default:
					return nil
				}
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			m.handleIncomingConn(ctx, c, tlsCfg, chanLn)
		}(rawConn)
	}
}

// handleIncomingConn 完成单连接的 mTLS 握手、SPIFFE 节点身份提取与序列吊销
// 检查，再按预检前缀区分反向下行连接与 gRPC 上行连接；任何一步失败都直接
// 关闭连接（fail-closed）。
func (m *Manager) handleIncomingConn(ctx context.Context, rawConn net.Conn, tlsCfg *tls.Config, chanLn *chanListener) {
	tlsConn := tls.Server(rawConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	defer cancel()

	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		_ = tlsConn.Close()
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = tlsConn.Close()
		return
	}
	leaf := state.PeerCertificates[0]
	nodeUUID, err := pki.ExtractSPIFFENodeUUID(leaf)
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	certSerial := pki.NormalizeBigIntSerial(leaf.SerialNumber)
	if m.opts.Verifier != nil && m.opts.Verifier.IsSerialRevoked(certSerial) {
		_ = tlsConn.Close()
		return
	}

	br := bufio.NewReaderSize(tlsConn, 4096)
	_ = tlsConn.SetReadDeadline(time.Now().Add(reverseReadTimeout))
	peeked, err := br.Peek(len(ReversePreface))
	if err != nil && len(peeked) == 0 {
		_ = tlsConn.Close()
		return
	}

	if len(peeked) == len(ReversePreface) && string(peeked) == ReversePreface {
		_, _ = br.Discard(len(ReversePreface))
		connEpoch, err := readReverseEpochLine(br, maxReverseHeaderBytes-len(ReversePreface))
		_ = tlsConn.SetReadDeadline(time.Time{})
		if err != nil || connEpoch == "" {
			_ = tlsConn.Close()
			return
		}
		bConn := &bufferedConn{Conn: tlsConn, br: br}
		if err := m.bindReverseConn(ctx, nodeUUID, certSerial, connEpoch, bConn); err != nil {
			log.Printf("reverse tunnel bind failed node=%s epoch=%s: %v", nodeUUID, connEpoch, err)
			_ = bConn.Close()
		}
		return
	}

	_ = tlsConn.SetReadDeadline(time.Time{})
	connID := m.nextConnID()
	priorOwner := m.readCurrentOwnerToken(ctx, nodeUUID)
	m.recordObservedOwner(connID, priorOwner)
	bConn := &bufferedConn{Conn: tlsConn, br: br}
	uc := &uplinkConn{
		Conn:       bConn,
		nodeUUID:   nodeUUID,
		certSerial: certSerial,
		connID:     connID,
		tlsState:   state,
		onClose: func() {
			m.clearObservedOwner(connID)
			m.handleUplinkClosed(nodeUUID, certSerial, connID)
		},
	}
	m.registerConn(nodeUUID, certSerial, connID, uc)
	if err := chanLn.Enqueue(ctx, uc); err != nil {
		_ = uc.Close()
	}
}

// readReverseEpochLine 逐字节读取反向连接的 conn_epoch 行（容忍 \r\n），
// 超过 maxLen 或为空时拒绝。
func readReverseEpochLine(br *bufio.Reader, maxLen int) (string, error) {
	if maxLen <= 0 {
		return "", errors.New("invalid max reverse header length")
	}
	buf := make([]byte, 0, 64)
	for len(buf) < maxLen {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			epoch := strings.TrimSpace(strings.TrimSuffix(string(buf), "\r"))
			if epoch == "" {
				return "", errors.New("empty conn_epoch")
			}
			return epoch, nil
		}
		buf = append(buf, b)
	}
	return "", errors.New("reverse header exceeds 256 bytes")
}

// bindReverseConn 把反向连接绑定到当前 epoch 匹配的上行会话：经 dialOnce 单次
// 消费包装成 gRPC ClientConn，替换会话上的旧反向连接并关闭旧连接；绑定期间
// 会话被取代则立即关闭新连接并返回错误。
func (m *Manager) bindReverseConn(ctx context.Context, nodeUUID, certSerial, connEpoch string, conn net.Conn) error {
	m.mu.RLock()
	sess := m.sessions[nodeUUID]
	m.mu.RUnlock()
	if sess == nil || sess.ConnEpoch != connEpoch {
		return errors.New("conn_epoch mismatch or no active uplink session")
	}

	connID := m.nextConnID()
	wrapped := &closeHookConn{
		Conn: conn,
		onClose: func() {
			m.unregisterConn(nodeUUID, certSerial, connID)
		},
	}

	var dialOnce sync.Once
	dialer := func(context.Context, string) (net.Conn, error) {
		var out net.Conn
		dialOnce.Do(func() {
			out = wrapped
		})
		if out == nil {
			return nil, errors.New("reverse tunnel connection already consumed")
		}
		return out, nil
	}

	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cc, err := grpc.DialContext(
		dialCtx,
		"passthrough:///tenon-reverse-node",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithBlock(),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(m.opts.MaxRecvMsgSize),
			grpc.MaxCallSendMsgSize(m.opts.MaxRecvMsgSize),
		),
	)
	if err != nil {
		return fmt.Errorf("create reverse grpc client: %w", err)
	}

	m.mu.Lock()
	current := m.sessions[nodeUUID]
	if current == nil || current.ConnEpoch != connEpoch {
		m.mu.Unlock()
		_ = cc.Close()
		_ = wrapped.Close()
		return errors.New("uplink session superseded before reverse bind")
	}
	current.mu.Lock()
	oldCC := current.revConn
	oldUnderlying := current.revUnderlying
	current.revConn = cc
	current.revUnderlying = wrapped
	current.mu.Unlock()
	m.mu.Unlock()

	m.registerConn(nodeUUID, certSerial, connID, wrapped)

	if oldCC != nil {
		_ = oldCC.Close()
	}
	if oldUnderlying != nil {
		_ = oldUnderlying.Close()
	}
	_ = ctx
	return nil
}

// GetSession 返回节点 UUID 对应的活跃会话，离线时返回 nil。
func (m *Manager) GetSession(nodeUUID string) *NodeSession {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	m.mu.RLock()
	sess := m.sessions[norm]
	m.mu.RUnlock()
	return sess
}

// ResolveTelemetryOwner 把遥测流绑定到已认证上行连接所属的不可变归属世代
// （conn_epoch + owner_token），而不是节点最新会话；连接不匹配时拒绝并要求重新握手。
func (m *Manager) ResolveTelemetryOwner(ctx context.Context) (string, string, string, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return "", "", "", status.Error(codes.Unauthenticated, "missing verified node identity")
	}
	connID := connIDFromContext(ctx)
	sess := m.GetSession(nodeUUID)
	if connID == "" || sess == nil || sess.UplinkConnID != connID || sess.ConnEpoch == "" || sess.OwnerToken == "" {
		return "", "", "", status.Error(codes.FailedPrecondition, "stale telemetry uplink; re-handshake required")
	}
	return m.opts.GatewayID, sess.ConnEpoch, sess.OwnerToken, nil
}

// GetReverseClientConn 返回节点 UUID 当前活跃的反向 gRPC ClientConn；无会话或
// 无反向连接时第二返回值为 nil。
func (m *Manager) GetReverseClientConn(nodeUUID string) (*NodeSession, *grpc.ClientConn, bool) {
	sess := m.GetSession(nodeUUID)
	if sess == nil {
		return nil, nil, false
	}
	cc := sess.ReverseConn()
	if cc == nil {
		return sess, nil, false
	}
	return sess, cc, true
}

// Handshake 处理 NodeLifecycleService.Handshake：校验证书身份、生成新 epoch 与
// owner_token、CAS 抢占 Redis 路由归属、取代旧会话并发布 node.online 事件。
func (m *Manager) Handshake(ctx context.Context, req *gatewayv1.HandshakeRequest) (*gatewayv1.HandshakeResponse, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}
	certSerial, _ := pki.CertSerialFromContext(ctx)
	connID := connIDFromContext(ctx)
	remoteAddr := remoteAddrFromContext(ctx)
	if req != nil && strings.TrimSpace(req.ClientIp) != "" && remoteAddr == "" {
		remoteAddr = strings.TrimSpace(req.ClientIp)
	}

	nowMs := time.Now().UnixMilli()
	connEpoch := m.nextEpoch()
	ownerToken := m.nextOwnerToken()
	priorOwner, hasObserved := m.consumeObservedOwner(connID)
	if !hasObserved {
		priorOwner = m.readCurrentOwnerToken(ctx, nodeUUID)
	}

	var protoVer uint32
	var nodeName string
	var capabilities []string
	var safeFlags map[string]bool
	if req != nil {
		protoVer = req.ProtocolVersion
		nodeName = req.NodeName
		capabilities = append([]string(nil), req.Capabilities...)
		if req.SafeFlags != nil {
			safeFlags = make(map[string]bool, len(req.SafeFlags))
			for key, value := range req.SafeFlags {
				safeFlags[key] = value
			}
		}
	}

	sess := &NodeSession{
		NodeUUID:        nodeUUID,
		ConnEpoch:       connEpoch,
		OwnerToken:      ownerToken,
		UplinkConnID:    connID,
		CertSerial:      certSerial,
		RemoteAddr:      remoteAddr,
		ConnectedAtMs:   nowMs,
		ProtocolVersion: protoVer,
	}
	sess.lastHeartbeat.Store(nowMs)

	claimed, err := m.ClaimRoute(ctx, sess, priorOwner)
	if err != nil {
		if connID != "" {
			m.closeSpecificConn(nodeUUID, connID)
		}
		return nil, status.Errorf(codes.Internal, "register gateway route: %v", err)
	}
	if !claimed {
		// 并发握手期间已有另一连接赢得归属：立即终止本次竞争失败的旧握手，不循环抢占
		if connID != "" {
			m.closeSpecificConn(nodeUUID, connID)
		}
		return nil, status.Error(codes.Aborted, "node route ownership claimed by a newer handshake")
	}

	m.mu.Lock()
	prev := m.sessions[nodeUUID]
	m.sessions[nodeUUID] = sess
	m.mu.Unlock()

	if prev != nil {
		prev.mu.Lock()
		oldCC := prev.revConn
		oldUnder := prev.revUnderlying
		prev.revConn = nil
		prev.revUnderlying = nil
		prev.mu.Unlock()
		if oldCC != nil {
			_ = oldCC.Close()
		}
		if oldUnder != nil {
			_ = oldUnder.Close()
		}
		if prev.UplinkConnID != "" && prev.UplinkConnID != connID {
			m.closeSpecificConn(nodeUUID, prev.UplinkConnID)
		}
	}

	// 在响应头 metadata 中回传 conn_epoch，节点据此立即打开 TENON-REV-H2 反向连接。
	_ = grpc.SetHeader(ctx, metadata.Pairs(
		"x-tenon-conn-epoch", connEpoch,
		"x-tenon-gateway-id", m.opts.GatewayID,
	))

	if m.opts.Events != nil {
		_, _ = m.opts.Events.PublishEvent(ctx, "node.online", nodeUUID, map[string]any{
			"node_uuid":          nodeUUID,
			"node_name":          nodeName,
			"agent_version":      strings.TrimSpace(req.GetAgentVersion()),
			"gateway_id":         m.opts.GatewayID,
			"internal_grpc_addr": m.opts.InternalAdvertiseAddr,
			"conn_epoch":         connEpoch,
			"connected_at_ms":    nowMs,
			"remote_addr":        remoteAddr,
			"protocol_version":   protoVer,
			"capabilities":       capabilities,
			"safe_flags":         safeFlags,
		})
	}
	if m.opts.OnPresenceChange != nil {
		m.opts.OnPresenceChange(ctx, nodeUUID, true)
	}

	initCfg := m.loadInitConfig(ctx, nodeUUID)
	return &gatewayv1.HandshakeResponse{
		Ok:           true,
		Code:         "OK",
		Message:      "handshake accepted",
		InitConfig:   initCfg,
		ServerTimeMs: nowMs,
	}, nil
}

// Heartbeat 处理 NodeLifecycleService.Heartbeat：校验会话与上行连接归属、CAS
// 续期路由 TTL，并把 Redis 中的配置过期标记回传节点。
func (m *Manager) Heartbeat(ctx context.Context, req *gatewayv1.HeartbeatRequest) (*gatewayv1.HeartbeatResponse, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}
	nowMs := time.Now().UnixMilli()
	sess := m.GetSession(nodeUUID)
	if sess == nil {
		return nil, status.Error(codes.FailedPrecondition, "no active handshake session; re-handshake required")
	}
	if connID := connIDFromContext(ctx); connID != "" && sess.UplinkConnID != "" && connID != sess.UplinkConnID {
		m.closeSpecificConn(nodeUUID, connID)
		return nil, status.Error(codes.FailedPrecondition, "stale uplink connection superseded")
	}
	refreshed, err := m.RefreshRoute(ctx, sess, nowMs)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "refresh route ownership: %v", err)
	}
	if !refreshed {
		// Redis 路由记录已丢失或已被其他网关副本接管：严禁凭旧心跳重建归属，立即断开要求重新握手
		_ = m.DisconnectNode(ctx, nodeUUID, "route ownership lost")
		return nil, status.Error(codes.FailedPrecondition, "route ownership lost; re-handshake required")
	}
	sess.lastHeartbeat.Store(nowMs)

	configStale := false
	if m.opts.Redis != nil {
		if val, err := m.opts.Redis.Get(ctx, RedisKeyConfigStalePrefix+nodeUUID).Result(); err == nil && (val == "1" || strings.EqualFold(val, "true")) {
			configStale = true
		}
	}
	_ = req
	return &gatewayv1.HeartbeatResponse{
		Ok:           true,
		ServerTimeMs: nowMs,
		ConfigStale:  configStale,
	}, nil
}

// ReportInventory 处理 NodeLifecycleService.ReportInventory，把节点清单事件
// 转发到 Redis Streams（带路由归属校验）。
func (m *Manager) ReportInventory(ctx context.Context, req *gatewayv1.ReportInventoryRequest) (*commonv1.Ack, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty inventory request")
	}
	gatewayID, connEpoch, ownerToken, err := m.ResolveTelemetryOwner(ctx)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(ownerToken))
	payload := map[string]any{
		"node_uuid":          nodeUUID,
		"reported_at_ms":     time.Now().UnixMilli(),
		"gateway_id":         gatewayID,
		"conn_epoch":         connEpoch,
		"owner_token_sha256": hex.EncodeToString(digest[:]),
	}
	if req.RefreshInfo != nil {
		raw, err := events.MarshalProtoJSON(req.RefreshInfo)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "marshal refresh_info: %v", err)
		}
		payload["refresh_info"] = raw
	}
	if req.MigInventory != nil {
		raw, err := events.MarshalProtoJSON(req.MigInventory)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "marshal mig_inventory: %v", err)
		}
		payload["mig_inventory"] = raw
	}
	if _, err := m.opts.Events.PublishOwnedInventory(ctx, RedisKeyRoutePrefix+nodeUUID, gatewayID, connEpoch, ownerToken, nodeUUID, payload); err != nil {
		if errors.Is(err, events.ErrInventoryRouteLost) {
			return nil, status.Error(codes.FailedPrecondition, "inventory route ownership lost; re-handshake required")
		}
		return nil, status.Error(codes.Unavailable, "inventory event publication unavailable")
	}
	return &commonv1.Ack{
		Ok:      true,
		Code:    "OK",
		Message: "inventory accepted",
	}, nil
}

// RenewCertificate 把 CSR 续期请求转发到 Django POST /api/auth/node/renew-cert。
func (m *Manager) RenewCertificate(ctx context.Context, req *gatewayv1.RenewCertificateRequest) (*gatewayv1.RenewCertificateResponse, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}
	if req == nil || len(bytes.TrimSpace(req.CsrPem)) == 0 {
		return nil, status.Error(codes.InvalidArgument, "csr_pem is required")
	}
	if m.opts.PanelInternalURL == "" {
		return nil, status.Error(codes.FailedPrecondition, "TENON_PANEL_INTERNAL_URL not configured")
	}

	certSerial, _ := pki.CertSerialFromContext(ctx)
	serial := strings.TrimSpace(req.CurrentSerial)
	if serial == "" {
		serial = certSerial
	}

	reqBody, err := json.Marshal(map[string]string{
		"node_uuid":           nodeUUID,
		"csr_pem":             string(req.CsrPem),
		"current_cert_serial": serial,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal renew-cert payload: %v", err)
	}

	endpoint := strings.TrimRight(m.opts.PanelInternalURL, "/") + "/api/auth/node/renew-cert"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "build renew-cert request: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if m.opts.InternalSecret != "" {
		httpReq.Header.Set("X-Tenon-Gateway-Secret", m.opts.InternalSecret)
	}

	resp, err := m.httpClient.Do(httpReq)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "panel renew-cert request failed: %v", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "read panel renew-cert response: %v", err)
	}

	parsed, parseErr := parseRenewCertResponse(bodyBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := fmt.Sprintf("panel returned HTTP %d", resp.StatusCode)
		if parseErr == nil && parsed.Message != "" {
			msg = parsed.Message
		}
		return &gatewayv1.RenewCertificateResponse{
			Ok:      false,
			Code:    "RENEW_REJECTED",
			Message: msg,
		}, nil
	}
	if parseErr != nil {
		return nil, status.Errorf(codes.Internal, "invalid panel renew-cert response: %v", parseErr)
	}
	return parsed, nil
}

var reliableOutputHex = regexp.MustCompile("^[0-9a-f]+$")
var reliableOutputHandle = regexp.MustCompile("^dispatch-[0-9a-f]{64}$")
var reliableOutputUUID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

// validReliableOutputEnvelope 在持久化写入 Redis 之前拒绝明文（含未知字段）信封；
// AEAD 认证只在持有私钥的 Panel 宿主内执行，网关只做结构与格式校验。
func validReliableOutputEnvelope(payload string) bool {
	if len(payload) == 0 || len(payload) > 150000 {
		return false
	}
	decoder := json.NewDecoder(strings.NewReader(payload))
	begin, err := decoder.Token()
	if err != nil || begin != json.Delim('{') {
		return false
	}
	raw := make(map[string]json.RawMessage, 10)
	for decoder.More() {
		keyValue, err := decoder.Token()
		key, ok := keyValue.(string)
		if err != nil || !ok || len(raw) >= 10 {
			return false
		}
		if _, exists := raw[key]; exists {
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
		raw[key] = value
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || len(raw) != 10 {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	fields := []string{"job_id", "request_id", "seq", "stream", "stream_offset", "version", "key_id", "ephemeral_public", "nonce", "ciphertext_b64"}
	for _, k := range fields {
		if _, ok := raw[k]; !ok {
			return false
		}
	}
	var version int
	if json.Unmarshal(raw["version"], &version) != nil || version != 1 {
		return false
	}
	for _, k := range []string{"seq", "stream_offset"} {
		var value uint64
		if string(raw[k]) == "null" || json.Unmarshal(raw[k], &value) != nil || value > (1<<53)-1 {
			return false
		}
	}
	var job, handle, stream string
	if json.Unmarshal(raw["job_id"], &job) != nil || !reliableOutputUUID.MatchString(job) ||
		json.Unmarshal(raw["request_id"], &handle) != nil || !reliableOutputHandle.MatchString(handle) ||
		json.Unmarshal(raw["stream"], &stream) != nil || (stream != "stdout" && stream != "stderr") {
		return false
	}
	for key, size := range map[string]int{"key_id": 64, "ephemeral_public": 64, "nonce": 24} {
		var value string
		if json.Unmarshal(raw[key], &value) != nil || len(value) != size || !reliableOutputHex.MatchString(value) {
			return false
		}
	}
	var encoded string
	if json.Unmarshal(raw["ciphertext_b64"], &encoded) != nil || len(encoded) > 146700 {
		return false
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return err == nil && len(ciphertext) >= 17 && len(ciphertext) <= 110016 && base64.StdEncoding.EncodeToString(ciphertext) == encoded
}

// ReportEvent 处理 NodeAsyncEventService.ReportEvent：校验 node_uuid 与证书身份
// 一致、校验可靠输出信封格式后转发到 Redis 事件流。
func (m *Manager) ReportEvent(ctx context.Context, req *gatewayv1.AsyncNodeEvent) (*commonv1.Ack, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty async event")
	}
	if req.NodeUuid != "" && !strings.EqualFold(strings.TrimSpace(req.NodeUuid), nodeUUID) {
		return nil, status.Error(codes.PermissionDenied, "node_uuid does not match client certificate")
	}
	if action := req.GetPluginNodeAction(); action != nil && strings.HasSuffix(strings.TrimSpace(action.Action), ":output_frame") {
		if action.Action != strings.TrimSpace(action.Action) || !validReliableOutputEnvelope(action.PayloadJson) {
			return nil, status.Error(codes.InvalidArgument, "invalid encrypted reliable output envelope")
		}
	}
	reqCopy := proto.Clone(req).(*gatewayv1.AsyncNodeEvent)
	reqCopy.NodeUuid = nodeUUID
	raw, err := events.MarshalProtoJSON(reqCopy)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "marshal async event: %v", err)
	}
	if action := req.GetPluginNodeAction(); action != nil {
		trimmedAction := strings.TrimSpace(action.Action)
		if strings.HasSuffix(trimmedAction, ":output_batch") {
			var batch struct {
				Frames []json.RawMessage `json:"frames"`
			}
			decoder := json.NewDecoder(strings.NewReader(action.PayloadJson))
			decoder.DisallowUnknownFields()
			if trimmedAction != action.Action || !strings.HasPrefix(trimmedAction, "plugin:") ||
				len(action.PayloadJson) > 1024*1024 || !json.Valid([]byte(action.PayloadJson)) ||
				decoder.Decode(&batch) != nil || len(batch.Frames) == 0 || len(batch.Frames) > 8 {
				return nil, status.Error(codes.InvalidArgument, "invalid output batch")
			}
			for _, frame := range batch.Frames {
				if !validReliableOutputEnvelope(string(frame)) {
					return nil, status.Error(codes.InvalidArgument, "invalid encrypted output frame")
				}
			}
			if m.opts.Events == nil {
				return nil, status.Error(codes.Unavailable, "business log publisher unavailable")
			}
			// 新的批量输出帧直接写入专用 sm:gateway:logs:v1 流；发布失败时返回可重试的
			// Unavailable，让 Node 保留本地缓冲队列，绝不回退到 sm:gateway:events。
			// 旧版 :output_frame 仍走 sm:gateway:events 的兼容路径。
			if _, err := m.opts.Events.PublishBusinessLogBatch(ctx, "node.business_log_output", nodeUUID, raw); err != nil {
				return nil, status.Errorf(codes.Unavailable, "publish business log batch: %v", err)
			}
			return &commonv1.Ack{
				Ok:      true,
				Code:    "OK",
				Message: "log batch queued",
			}, nil
		}
	}
	if m.opts.Events != nil {
		if _, err := m.opts.Events.PublishEvent(ctx, "node.async_event", nodeUUID, raw); err != nil {
			return nil, status.Errorf(codes.Unavailable, "publish async event: %v", err)
		}
	}
	return &commonv1.Ack{
		Ok:      true,
		Code:    "OK",
		Message: "event accepted",
	}, nil
}

// Revoke 立即关闭与吊销证书序列或 node_uuid 匹配的全部连接，并断开受影响节点。
func (m *Manager) Revoke(ev pki.RevocationEvent) {
	serial := pki.NormalizeSerial(ev.Serial)
	nodeUUID := strings.ToLower(strings.TrimSpace(ev.NodeUUID))

	var closers []io.Closer
	affectedNodes := make(map[string]struct{})

	m.mu.Lock()
	if serial != "" {
		if set := m.connsBySerial[serial]; set != nil {
			for _, c := range set {
				closers = append(closers, c)
			}
			delete(m.connsBySerial, serial)
		}
		for nu, sess := range m.sessions {
			if sess.CertSerial == serial {
				affectedNodes[nu] = struct{}{}
			}
		}
	}
	if nodeUUID != "" {
		if set := m.connsByNode[nodeUUID]; set != nil {
			for _, c := range set {
				closers = append(closers, c)
			}
			delete(m.connsByNode, nodeUUID)
		}
		if _, exists := m.sessions[nodeUUID]; exists {
			affectedNodes[nodeUUID] = struct{}{}
		}
	}
	m.mu.Unlock()

	for _, c := range closers {
		_ = c.Close()
	}
	for nu := range affectedNodes {
		_ = m.DisconnectNode(context.Background(), nu, "certificate revoked")
	}
}

// DisconnectNode 关闭节点的全部隧道、移除会话，并在本副本仍拥有归属时清理 Redis 路由。
func (m *Manager) DisconnectNode(ctx context.Context, nodeUUID, reason string) error {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	if norm == "" {
		return nil
	}

	var closers []io.Closer
	m.mu.Lock()
	sess := m.sessions[norm]
	if sess != nil {
		delete(m.sessions, norm)
	}
	if set := m.connsByNode[norm]; set != nil {
		for _, c := range set {
			closers = append(closers, c)
		}
		delete(m.connsByNode, norm)
	}
	if sess != nil && sess.CertSerial != "" {
		if sSet := m.connsBySerial[sess.CertSerial]; sSet != nil {
			delete(sSet, sess.UplinkConnID)
			if len(sSet) == 0 {
				delete(m.connsBySerial, sess.CertSerial)
			}
		}
	}
	m.mu.Unlock()

	if sess != nil {
		sess.mu.Lock()
		cc := sess.revConn
		under := sess.revUnderlying
		sess.revConn = nil
		sess.revUnderlying = nil
		sess.mu.Unlock()
		if cc != nil {
			_ = cc.Close()
		}
		if under != nil {
			_ = under.Close()
		}
	}
	for _, c := range closers {
		_ = c.Close()
	}

	if sess != nil {
		m.cleanupRouteAndPublishOffline(ctx, sess, reason)
		if m.opts.OnPresenceChange != nil {
			m.opts.OnPresenceChange(ctx, sess.NodeUUID, false)
		}
	}
	return nil
}

// Stats 返回已连接节点统计，可按 nodeUUIDs 过滤；结果按 node_uuid 排序。
func (m *Manager) Stats(nodeUUIDs []string) []*internalv1.ConnectedNodeStats {
	var filter map[string]struct{}
	if len(nodeUUIDs) > 0 {
		filter = make(map[string]struct{}, len(nodeUUIDs))
		for _, id := range nodeUUIDs {
			filter[strings.ToLower(strings.TrimSpace(id))] = struct{}{}
		}
	}

	m.mu.RLock()
	capacity := len(m.sessions)
	if filter != nil {
		capacity = min(capacity, len(filter))
	}
	out := make([]*internalv1.ConnectedNodeStats, 0, capacity)
	appendStats := func(sess *NodeSession) {
		active := sess.activeStreams.Load()
		if active < 0 {
			active = 0
		}
		out = append(out, &internalv1.ConnectedNodeStats{
			NodeUuid:        sess.NodeUUID,
			RemoteAddr:      sess.RemoteAddr,
			ActiveStreams:   uint32(active),
			ConnectedAtMs:   sess.ConnectedAtMs,
			LastHeartbeatMs: sess.lastHeartbeat.Load(),
			ProtocolVersion: sess.ProtocolVersion,
		})
	}
	if filter == nil {
		for _, sess := range m.sessions {
			appendStats(sess)
		}
	} else {
		for nodeUUID := range filter {
			if sess, ok := m.sessions[nodeUUID]; ok {
				appendStats(sess)
			}
		}
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeUuid < out[j].NodeUuid
	})
	return out
}

// ConnectedCount 返回当前连接的节点数。
func (m *Manager) ConnectedCount() uint32 {
	m.mu.RLock()
	n := uint32(len(m.sessions))
	m.mu.RUnlock()
	return n
}

// CloseAll 逐个优雅断开全部活跃会话（网关关闭时调用）。
func (m *Manager) CloseAll(ctx context.Context) {
	m.mu.RLock()
	uuids := make([]string, 0, len(m.sessions))
	for nu := range m.sessions {
		uuids = append(uuids, nu)
	}
	m.mu.RUnlock()
	for _, nu := range uuids {
		_ = m.DisconnectNode(ctx, nu, "gateway shutdown")
	}
}

// handleUplinkClosed 是上行连接关闭回调：仅当该 connID 仍是当前会话的上行连接时
// 才移除会话、关闭反向连接、清理路由并发布离线事件，避免误伤已被新连接取代的会话。
func (m *Manager) handleUplinkClosed(nodeUUID, certSerial, connID string) {
	m.unregisterConn(nodeUUID, certSerial, connID)

	m.mu.Lock()
	sess := m.sessions[nodeUUID]
	if sess == nil || sess.UplinkConnID != connID {
		m.mu.Unlock()
		return
	}
	delete(m.sessions, nodeUUID)
	m.mu.Unlock()

	sess.mu.Lock()
	cc := sess.revConn
	under := sess.revUnderlying
	sess.revConn = nil
	sess.revUnderlying = nil
	sess.mu.Unlock()
	if cc != nil {
		_ = cc.Close()
	}
	if under != nil {
		_ = under.Close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	m.cleanupRouteAndPublishOffline(ctx, sess, "uplink closed")
	if m.opts.OnPresenceChange != nil {
		m.opts.OnPresenceChange(ctx, sess.NodeUUID, false)
	}
}

// cleanupRouteAndPublishOffline 释放本会话持有的 Redis 路由归属（CAS 三字段匹配）
// 并发布 node.offline 事件；失败仅忽略，不阻断断开流程。
func (m *Manager) cleanupRouteAndPublishOffline(ctx context.Context, sess *NodeSession, reason string) {
	_, _ = m.ReleaseRoute(ctx, sess.NodeUUID, m.opts.GatewayID, sess.ConnEpoch, sess.OwnerToken)
	if m.opts.Events != nil {
		_, _ = m.opts.Events.PublishEvent(ctx, "node.offline", sess.NodeUUID, map[string]any{
			"node_uuid":  sess.NodeUUID,
			"gateway_id": m.opts.GatewayID,
			"conn_epoch": sess.ConnEpoch,
			"reason":     reason,
		})
	}
}

// readCurrentOwnerToken 读取 Redis 路由中当前 owner_token，供握手时 CAS 校验；
// Redis 不可用或无记录时返回空串。
func (m *Manager) readCurrentOwnerToken(ctx context.Context, nodeUUID string) string {
	if m.opts.Redis == nil {
		return ""
	}
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	if norm == "" {
		return ""
	}
	val, err := m.opts.Redis.HGet(ctx, RedisKeyRoutePrefix+norm, "owner_token").Result()
	if err != nil {
		return ""
	}
	return val
}

// recordObservedOwner 记录连接建立时观测到的前归属 token，供握手 CAS 校验使用。
func (m *Manager) recordObservedOwner(connID, priorOwner string) {
	if connID == "" {
		return
	}
	m.mu.Lock()
	m.observedOwnerByConn[connID] = priorOwner
	m.mu.Unlock()
}

// consumeObservedOwner 取出并删除某连接观测到的前归属 token（一次性消费）。
func (m *Manager) consumeObservedOwner(connID string) (string, bool) {
	if connID == "" {
		return "", false
	}
	m.mu.Lock()
	val, ok := m.observedOwnerByConn[connID]
	delete(m.observedOwnerByConn, connID)
	m.mu.Unlock()
	return val, ok
}

// clearObservedOwner 清除某连接观测到的前归属 token 记录。
func (m *Manager) clearObservedOwner(connID string) {
	if connID == "" {
		return
	}
	m.mu.Lock()
	delete(m.observedOwnerByConn, connID)
	m.mu.Unlock()
}

// ClaimRoute 以 expectedPriorOwner 做 CAS 在 Redis 中原子声明节点路由归属；
// 返回 false 表示归属已被更新的握手抢占。
func (m *Manager) ClaimRoute(ctx context.Context, sess *NodeSession, expectedPriorOwner string) (bool, error) {
	if sess == nil {
		return false, errors.New("nil session")
	}
	if m.opts.Redis == nil {
		return true, nil
	}
	norm := strings.ToLower(strings.TrimSpace(sess.NodeUUID))
	routeKey := RedisKeyRoutePrefix + norm
	ttlMs := m.opts.RouteTTL.Milliseconds()
	if ttlMs <= 0 {
		ttlMs = 90_000
	}
	res, err := claimRouteScript.Run(
		ctx,
		m.opts.Redis,
		[]string{routeKey},
		expectedPriorOwner,
		m.opts.GatewayID,
		m.opts.InternalAdvertiseAddr,
		sess.ConnectedAtMs,
		sess.ConnEpoch,
		sess.OwnerToken,
		sess.lastHeartbeat.Load(),
		ttlMs,
		m.opts.RelayAdvertiseAddr,
	).Int()
	if err != nil {
		return false, err
	}
	if res != 1 {
		return false, nil
	}
	_ = m.refreshInstanceKey(ctx, sess.lastHeartbeat.Load())
	return true, nil
}

// RefreshRoute 仅在 gateway_id、conn_epoch、owner_token 三字段全匹配时原子续期节点路由 TTL；
// 绝不重建已丢失的 Redis 路由键。
func (m *Manager) RefreshRoute(ctx context.Context, sess *NodeSession, nowMs int64) (bool, error) {
	if sess == nil {
		return false, errors.New("nil session")
	}
	if m.opts.Redis == nil {
		return true, nil
	}
	norm := strings.ToLower(strings.TrimSpace(sess.NodeUUID))
	routeKey := RedisKeyRoutePrefix + norm
	ttlMs := m.opts.RouteTTL.Milliseconds()
	if ttlMs <= 0 {
		ttlMs = 90_000
	}
	res, err := refreshRouteScript.Run(
		ctx,
		m.opts.Redis,
		[]string{routeKey},
		m.opts.GatewayID,
		sess.ConnEpoch,
		sess.OwnerToken,
		nowMs,
		m.opts.InternalAdvertiseAddr,
		ttlMs,
		m.opts.RelayAdvertiseAddr,
	).Int()
	if err != nil {
		return false, err
	}
	if res != 1 {
		return false, nil
	}
	_ = m.refreshInstanceKey(ctx, nowMs)
	return true, nil
}

// ReleaseRoute 仅在 gateway_id、conn_epoch、owner_token 三字段全匹配时原子删除节点路由记录。
func (m *Manager) ReleaseRoute(ctx context.Context, nodeUUID, gatewayID, connEpoch, ownerToken string) (bool, error) {
	if m.opts.Redis == nil {
		return true, nil
	}
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	if norm == "" {
		return false, nil
	}
	res, err := releaseRouteScript.Run(
		ctx,
		m.opts.Redis,
		[]string{RedisKeyRoutePrefix + norm},
		gatewayID,
		connEpoch,
		ownerToken,
	).Int()
	if err != nil {
		return false, err
	}
	return res == 1, nil
}

// LookupRouteOwner 从 Redis 读取节点的权威归属记录；Redis 未配置时回退到本机会话表。
func (m *Manager) LookupRouteOwner(ctx context.Context, nodeUUID string) (RouteOwner, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	if norm == "" {
		return RouteOwner{}, false, nil
	}
	if m.opts.Redis == nil {
		if sess := m.GetSession(norm); sess != nil {
			return RouteOwner{
				NodeUUID:         norm,
				GatewayID:        m.opts.GatewayID,
				InternalGRPCAddr: m.opts.InternalAdvertiseAddr,
				RelayGRPCAddr:    m.opts.RelayAdvertiseAddr,
				ConnEpoch:        sess.ConnEpoch,
				OwnerToken:       sess.OwnerToken,
			}, true, nil
		}
		return RouteOwner{}, false, nil
	}
	vals, err := m.opts.Redis.HGetAll(ctx, RedisKeyRoutePrefix+norm).Result()
	if err != nil {
		return RouteOwner{}, false, err
	}
	if len(vals) == 0 || strings.TrimSpace(vals["gateway_id"]) == "" {
		return RouteOwner{}, false, nil
	}
	return RouteOwner{
		NodeUUID:         norm,
		GatewayID:        strings.TrimSpace(vals["gateway_id"]),
		InternalGRPCAddr: strings.TrimSpace(vals["internal_grpc_addr"]),
		RelayGRPCAddr:    strings.TrimSpace(vals["relay_grpc_addr"]),
		ConnEpoch:        strings.TrimSpace(vals["conn_epoch"]),
		OwnerToken:       strings.TrimSpace(vals["owner_token"]),
	}, true, nil
}

// GatewayID 返回本网关副本配置的唯一 ID。
func (m *Manager) GatewayID() string {
	return m.opts.GatewayID
}

// nextOwnerToken 生成 16 字节随机十六进制串，作为本次连接的独占归属令牌。
func (m *Manager) nextOwnerToken() string {
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	return hex.EncodeToString(rnd[:])
}

// refreshInstanceKey 刷新本网关副本实例登记（连接节点数、更新时间）并续 TTL。
func (m *Manager) refreshInstanceKey(ctx context.Context, nowMs int64) error {
	if m.opts.Redis == nil || m.opts.GatewayID == "" {
		return nil
	}
	instKey := RedisKeyInstancePrefix + m.opts.GatewayID
	pipe := m.opts.Redis.Pipeline()
	pipe.HSet(ctx, instKey,
		"gateway_id", m.opts.GatewayID,
		"internal_grpc_addr", m.opts.InternalAdvertiseAddr,
		"connected_nodes", m.ConnectedCount(),
		"updated_at_ms", nowMs,
	)
	pipe.Expire(ctx, instKey, m.opts.RouteTTL)
	_, err := pipe.Exec(ctx)
	return err
}

// loadInitConfig 从 Redis 读取节点初始化配置（心跳周期、上传间隔、命令策略、
// 计划任务）；无记录或解析失败时回落默认值，不阻断握手。
func (m *Manager) loadInitConfig(ctx context.Context, nodeUUID string) *gatewayv1.NodeInitConfig {
	cfg := &gatewayv1.NodeInitConfig{
		HeartbeatTime:      15,
		UploadDataInterval: 3,
		CommandPolicy:      &commonv1.CommandPolicy{},
	}
	if m.opts.Redis == nil {
		return cfg
	}
	raw, err := m.opts.Redis.Get(ctx, RedisKeyInitConfigPrefix+nodeUUID).Result()
	if err != nil || strings.TrimSpace(raw) == "" {
		return cfg
	}
	var parsed struct {
		HeartbeatTime      uint32 `json:"heartbeat_time"`
		UploadDataInterval uint32 `json:"upload_data_interval"`
		CommandPolicy      struct {
			DisableCommandList string `json:"disable_command_list"`
			WarnCommandList    string `json:"warn_command_list"`
			Strict             bool   `json:"strict"`
		} `json:"command_policy"`
		Tasks []*commonv1.ScheduledTaskSpec `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return cfg
	}
	if parsed.HeartbeatTime > 0 {
		cfg.HeartbeatTime = parsed.HeartbeatTime
	}
	if parsed.UploadDataInterval > 0 {
		cfg.UploadDataInterval = parsed.UploadDataInterval
	}
	cfg.CommandPolicy = &commonv1.CommandPolicy{
		DisableCommandList: parsed.CommandPolicy.DisableCommandList,
		WarnCommandList:    parsed.CommandPolicy.WarnCommandList,
		Strict:             parsed.CommandPolicy.Strict,
	}
	cfg.Tasks = parsed.Tasks
	return cfg
}

// registerConn 把连接同时登记到 nodeUUID 与证书序列两个索引，供吊销/断开时定位。
func (m *Manager) registerConn(nodeUUID, certSerial, connID string, c io.Closer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if nodeUUID != "" {
		set := m.connsByNode[nodeUUID]
		if set == nil {
			set = make(map[string]io.Closer)
			m.connsByNode[nodeUUID] = set
		}
		set[connID] = c
	}
	if certSerial != "" {
		set := m.connsBySerial[certSerial]
		if set == nil {
			set = make(map[string]io.Closer)
			m.connsBySerial[certSerial] = set
		}
		set[connID] = c
	}
}

// unregisterConn 从 nodeUUID 与证书序列索引中移除连接；索引清空时删除条目。
func (m *Manager) unregisterConn(nodeUUID, certSerial, connID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if set := m.connsByNode[nodeUUID]; set != nil {
		delete(set, connID)
		if len(set) == 0 {
			delete(m.connsByNode, nodeUUID)
		}
	}
	if set := m.connsBySerial[certSerial]; set != nil {
		delete(set, connID)
		if len(set) == 0 {
			delete(m.connsBySerial, certSerial)
		}
	}
}

// closeSpecificConn 只关闭指定 nodeUUID 下的指定连接 ID，不触碰其他连接。
func (m *Manager) closeSpecificConn(nodeUUID, connID string) {
	m.mu.RLock()
	var c io.Closer
	if set := m.connsByNode[nodeUUID]; set != nil {
		c = set[connID]
	}
	m.mu.RUnlock()
	if c != nil {
		_ = c.Close()
	}
}

// nextEpoch 生成全局唯一 conn_epoch：毫秒时间戳 + 自增序号 + 随机后缀。
func (m *Manager) nextEpoch() string {
	seq := m.epochSeq.Add(1)
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%d-%d-%s", time.Now().UnixMilli(), seq, hex.EncodeToString(rnd[:]))
}

// nextConnID 生成本进程内单调递增的连接 ID（c-<seq>）。
func (m *Manager) nextConnID() string {
	return "c-" + strconv.FormatUint(m.connSeq.Add(1), 10)
}

// parseRenewCertResponse 兼容解析 Panel 续期证书响应的多种字段形态（平铺 / data
// 嵌套、多别名、ISO 时间），统一为 RenewCertificateResponse。
func parseRenewCertResponse(body []byte) (*gatewayv1.RenewCertificateResponse, error) {
	type certFields struct {
		CertificatePEM string `json:"certificate_pem"`
		ClientCertPEM  string `json:"client_cert_pem"`
		CertPEM        string `json:"cert_pem"`
		CAChainPEM     string `json:"ca_chain_pem"`
		CAPEM          string `json:"ca_pem"`
		ExpiresAtMs    int64  `json:"expires_at_ms"`
		ExpiresAt      string `json:"expires_at"`
		Serial         string `json:"serial"`
		SerialNumber   string `json:"serial_number"`
	}
	var flat struct {
		Ok      *bool  `json:"ok"`
		Status  *int   `json:"status"`
		Code    string `json:"code"`
		Message string `json:"message"`
		certFields
		Data certFields `json:"data"`
	}
	if err := json.Unmarshal(body, &flat); err != nil {
		return nil, err
	}
	certPEM := firstNonEmpty(
		flat.CertificatePEM, flat.ClientCertPEM, flat.CertPEM,
		flat.Data.CertificatePEM, flat.Data.ClientCertPEM, flat.Data.CertPEM,
	)
	caPEM := firstNonEmpty(flat.CAChainPEM, flat.CAPEM, flat.Data.CAChainPEM, flat.Data.CAPEM)
	serial := firstNonEmpty(flat.Serial, flat.SerialNumber, flat.Data.Serial, flat.Data.SerialNumber)
	expires := flat.ExpiresAtMs
	if expires == 0 {
		expires = flat.Data.ExpiresAtMs
	}
	if expires == 0 {
		if iso := firstNonEmpty(flat.ExpiresAt, flat.Data.ExpiresAt); iso != "" {
			if parsed, err := time.Parse(time.RFC3339, iso); err == nil {
				expires = parsed.UnixMilli()
			}
		}
	}
	okVal := certPEM != ""
	if flat.Ok != nil {
		okVal = *flat.Ok
	} else if flat.Status != nil {
		okVal = *flat.Status == 1 && certPEM != ""
	}
	code := flat.Code
	if code == "" {
		if okVal {
			code = "OK"
		} else {
			code = "ERROR"
		}
	}
	return &gatewayv1.RenewCertificateResponse{
		Ok:             okVal,
		Code:           code,
		Message:        flat.Message,
		CertificatePem: []byte(certPEM),
		CaChainPem:     []byte(caPEM),
		ExpiresAtMs:    expires,
		Serial:         serial,
	}, nil
}

// firstNonEmpty 返回第一个非空白字符串。
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// PreHandshakenCreds 把已完成 mTLS 握手的 *uplinkConn 适配为 gRPC TransportCredentials（仅服务端使用）。
type PreHandshakenCreds struct{}

func (PreHandshakenCreds) ClientHandshake(_ context.Context, _ string, c net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return c, nil, errors.New("PreHandshakenCreds is server-only")
}

func (PreHandshakenCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	uc, ok := rawConn.(*uplinkConn)
	if !ok {
		return nil, nil, errors.New("unexpected non-uplink connection")
	}
	return uc, &pki.NodeAuthInfo{
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
		NodeUUID:       uc.nodeUUID,
		CertSerial:     uc.certSerial,
		ConnID:         uc.connID,
		TLSState:       uc.tlsState,
	}, nil
}

func (PreHandshakenCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: "tls",
		SecurityVersion:  "1.3",
	}
}

func (PreHandshakenCreds) Clone() credentials.TransportCredentials {
	return PreHandshakenCreds{}
}

func (PreHandshakenCreds) OverrideServerName(string) error {
	return nil
}

// NewGRPCServer 构造使用 PreHandshakenCreds 的 gRPC server，用于 mTLS 上行连接。
func NewGRPCServer(maxRecvMsgSize int, opts ...grpc.ServerOption) *grpc.Server {
	if maxRecvMsgSize <= 0 {
		maxRecvMsgSize = 32 * 1024 * 1024
	}
	base := []grpc.ServerOption{
		grpc.Creds(PreHandshakenCreds{}),
		grpc.MaxRecvMsgSize(maxRecvMsgSize),
		grpc.MaxSendMsgSize(maxRecvMsgSize),
	}
	base = append(base, opts...)
	return grpc.NewServer(base...)
}

// connIDFromContext 从 gRPC peer 认证信息中提取连接 ID；无认证信息时返回空串。
func connIDFromContext(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.AuthInfo == nil {
		return ""
	}
	switch info := p.AuthInfo.(type) {
	case pki.NodeAuthInfo:
		return info.ConnID
	case *pki.NodeAuthInfo:
		if info == nil {
			return ""
		}
		return info.ConnID
	default:
		return ""
	}
}

func remoteAddrFromContext(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.Addr == nil {
		return ""
	}
	return p.Addr.String()
}

// bufferedConn 带 bufio 缓冲的连接包装：预检读取的字节不丢失，gRPC 后续读取从缓冲继续。
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

// closeHookConn 在 Close 时通过 sync.Once 触发一次 onClose 回调的连接包装。
type closeHookConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *closeHookConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// uplinkConn 携带节点身份（nodeUUID、证书序列、连接 ID、TLS 状态）的上行连接包装；
// Close 时触发一次 onClose 回调（清理观测归属并处理会话下线）。
type uplinkConn struct {
	net.Conn
	nodeUUID   string
	certSerial string
	connID     string
	tlsState   tls.ConnectionState
	once       sync.Once
	onClose    func()
}

func (u *uplinkConn) Close() error {
	err := u.Conn.Close()
	u.once.Do(func() {
		if u.onClose != nil {
			u.onClose()
		}
	})
	return err
}

// chanListener 以 channel 模拟的 net.Listener：把已完成握手的连接入队，供 gRPC
// server 的 Accept 消费；Close 后拒绝新连接。
type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 128),
		done: make(chan struct{}),
	}
}

func (l *chanListener) Enqueue(ctx context.Context, c net.Conn) error {
	select {
	case <-l.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case l.ch <- c:
		return nil
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case c, ok := <-l.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.done)
	})
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}
