package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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
	// ReversePreface identifies a reverse HTTP/2 downlink connection on the mTLS listener.
	ReversePreface = "TENON-REV-H2\n"

	maxReverseHeaderBytes = 256
	reverseReadTimeout    = 5 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second

	RedisKeyRoutePrefix       = "sm:gw:route:"
	RedisKeyInstancePrefix    = "sm:gw:instance:"
	RedisKeyInitConfigPrefix  = "sm:gw:init_config:"
	RedisKeyConfigStalePrefix = "sm:gw:config_stale:"
)

var compareAndDeleteRouteScript = redis.NewScript(`
local cur = redis.call('HGET', KEYS[1], 'conn_epoch')
if cur == ARGV[1] then
	return redis.call('DEL', KEYS[1])
end
return 0
`)

// Options configures the tunnel Manager.
type Options struct {
	GatewayID             string
	InternalAdvertiseAddr string
	PanelInternalURL      string
	InternalSecret        string
	RouteTTL              time.Duration
	MaxRecvMsgSize        int
	Redis                 redis.Cmdable
	Events                *events.Publisher
	Verifier              *pki.Verifier
	HTTPClient            *http.Client
	OnPresenceChange      func(ctx context.Context, nodeUUID string, online bool)
}

// NodeSession represents a connected node's uplink and optional reverse downlink state.
type NodeSession struct {
	NodeUUID        string
	ConnEpoch       string
	UplinkConnID    string
	CertSerial      string
	RemoteAddr      string
	ConnectedAtMs   int64
	ProtocolVersion uint32

	mu            sync.RWMutex
	revConn       *grpc.ClientConn
	revUnderlying io.Closer
	lastHeartbeat atomic.Int64
	activeStreams atomic.Int32
}

// ReverseConn returns the active reverse gRPC ClientConn bound to this session, if any.
func (s *NodeSession) ReverseConn() *grpc.ClientConn {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	cc := s.revConn
	s.mu.RUnlock()
	return cc
}

// AddActiveStreams adjusts the active stream/RPC counter for telemetry/stats reporting.
func (s *NodeSession) AddActiveStreams(delta int32) int32 {
	if s == nil {
		return 0
	}
	return s.activeStreams.Add(delta)
}

// Manager manages dual HTTP/2 mTLS tunnels, Redis route registration, and lifecycle/async event RPCs.
type Manager struct {
	gatewayv1.UnimplementedNodeLifecycleServiceServer
	gatewayv1.UnimplementedNodeAsyncEventServiceServer

	opts       Options
	httpClient *http.Client
	epochSeq   atomic.Uint64
	connSeq    atomic.Uint64

	mu            sync.RWMutex
	sessions      map[string]*NodeSession
	connsByNode   map[string]map[string]io.Closer
	connsBySerial map[string]map[string]io.Closer
}

// NewManager creates a new tunnel Manager.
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
		opts:          opts,
		httpClient:    hc,
		sessions:      make(map[string]*NodeSession),
		connsByNode:   make(map[string]map[string]io.Closer),
		connsBySerial: make(map[string]map[string]io.Closer),
	}
}

// ServeListener accepts mTLS connections on rawLn, demultiplexing reverse HTTP/2 downlink
// connections ("TENON-REV-H2\n<conn_epoch>\n") from standard gRPC uplink connections.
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
	bConn := &bufferedConn{Conn: tlsConn, br: br}
	uc := &uplinkConn{
		Conn:       bConn,
		nodeUUID:   nodeUUID,
		certSerial: certSerial,
		connID:     connID,
		tlsState:   state,
		onClose: func() {
			m.handleUplinkClosed(nodeUUID, certSerial, connID)
		},
	}
	m.registerConn(nodeUUID, certSerial, connID, uc)
	if err := chanLn.Enqueue(ctx, uc); err != nil {
		_ = uc.Close()
	}
}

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

// GetSession returns the active session for a node UUID, or nil if offline.
func (m *Manager) GetSession(nodeUUID string) *NodeSession {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	m.mu.RLock()
	sess := m.sessions[norm]
	m.mu.RUnlock()
	return sess
}

// GetReverseClientConn returns the active reverse *grpc.ClientConn for a node UUID.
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

// Handshake handles NodeLifecycleService.Handshake.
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
		UplinkConnID:    connID,
		CertSerial:      certSerial,
		RemoteAddr:      remoteAddr,
		ConnectedAtMs:   nowMs,
		ProtocolVersion: protoVer,
	}
	sess.lastHeartbeat.Store(nowMs)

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

	// Send conn_epoch in response header metadata so the node immediately opens TENON-REV-H2.
	_ = grpc.SetHeader(ctx, metadata.Pairs(
		"x-tenon-conn-epoch", connEpoch,
		"x-tenon-gateway-id", m.opts.GatewayID,
	))

	if err := m.writeRouteAndInstance(ctx, sess); err != nil {
		return nil, status.Errorf(codes.Internal, "register gateway route: %v", err)
	}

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

// Heartbeat handles NodeLifecycleService.Heartbeat.
func (m *Manager) Heartbeat(ctx context.Context, req *gatewayv1.HeartbeatRequest) (*gatewayv1.HeartbeatResponse, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}
	nowMs := time.Now().UnixMilli()
	sess := m.GetSession(nodeUUID)
	if sess != nil {
		sess.lastHeartbeat.Store(nowMs)
		_ = m.refreshRouteAndInstance(ctx, sess, nowMs)
	} else if m.opts.Redis != nil {
		_ = m.opts.Redis.Expire(ctx, RedisKeyRoutePrefix+nodeUUID, m.opts.RouteTTL).Err()
		_ = m.refreshInstanceKey(ctx, nowMs)
	}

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

// ReportInventory handles NodeLifecycleService.ReportInventory and forwards inventory events to Redis Streams.
func (m *Manager) ReportInventory(ctx context.Context, req *gatewayv1.ReportInventoryRequest) (*commonv1.Ack, error) {
	nodeUUID, ok := pki.NodeUUIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "empty inventory request")
	}
	payload := map[string]any{
		"node_uuid":      nodeUUID,
		"reported_at_ms": time.Now().UnixMilli(),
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
	if m.opts.Events != nil {
		if _, err := m.opts.Events.PublishEvent(ctx, "node.inventory_reported", nodeUUID, payload); err != nil {
			return nil, status.Errorf(codes.Unavailable, "publish inventory event: %v", err)
		}
	}
	return &commonv1.Ack{
		Ok:      true,
		Code:    "OK",
		Message: "inventory accepted",
	}, nil
}

// RenewCertificate forwards CSR renewal to Django POST /api/auth/node/renew-cert.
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

// Reject plaintext (including unknown fields) before durable Redis publication.
// AEAD authentication is performed only inside the Panel host, which owns the private key.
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

// ReportEvent handles NodeAsyncEventService.ReportEvent after verifying node_uuid ownership.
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

// Revoke immediately closes all connections matching the revoked certificate serial or node_uuid.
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

// DisconnectNode closes all tunnels for a node, removes its session, and cleans Redis route if owned.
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

// Stats returns connected node statistics optionally filtered by nodeUUIDs.
func (m *Manager) Stats(nodeUUIDs []string) []*internalv1.ConnectedNodeStats {
	var filter map[string]struct{}
	if len(nodeUUIDs) > 0 {
		filter = make(map[string]struct{}, len(nodeUUIDs))
		for _, id := range nodeUUIDs {
			filter[strings.ToLower(strings.TrimSpace(id))] = struct{}{}
		}
	}

	m.mu.RLock()
	out := make([]*internalv1.ConnectedNodeStats, 0, len(m.sessions))
	for nu, sess := range m.sessions {
		if filter != nil {
			if _, ok := filter[nu]; !ok {
				continue
			}
		}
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
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeUuid < out[j].NodeUuid
	})
	return out
}

// ConnectedCount returns the number of currently connected nodes.
func (m *Manager) ConnectedCount() uint32 {
	m.mu.RLock()
	n := uint32(len(m.sessions))
	m.mu.RUnlock()
	return n
}

// CloseAll disconnects all active sessions gracefully.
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

func (m *Manager) cleanupRouteAndPublishOffline(ctx context.Context, sess *NodeSession, reason string) {
	if m.opts.Redis != nil {
		_, _ = compareAndDeleteRouteScript.Run(ctx, m.opts.Redis, []string{RedisKeyRoutePrefix + sess.NodeUUID}, sess.ConnEpoch).Result()
	}
	if m.opts.Events != nil {
		_, _ = m.opts.Events.PublishEvent(ctx, "node.offline", sess.NodeUUID, map[string]any{
			"node_uuid":  sess.NodeUUID,
			"gateway_id": m.opts.GatewayID,
			"conn_epoch": sess.ConnEpoch,
			"reason":     reason,
		})
	}
}

func (m *Manager) writeRouteAndInstance(ctx context.Context, sess *NodeSession) error {
	if m.opts.Redis == nil {
		return nil
	}
	routeKey := RedisKeyRoutePrefix + sess.NodeUUID
	pipe := m.opts.Redis.Pipeline()
	pipe.HSet(ctx, routeKey,
		"gateway_id", m.opts.GatewayID,
		"internal_grpc_addr", m.opts.InternalAdvertiseAddr,
		"connected_at", sess.ConnectedAtMs,
		"conn_epoch", sess.ConnEpoch,
		"last_heartbeat_ms", sess.lastHeartbeat.Load(),
	)
	pipe.Expire(ctx, routeKey, m.opts.RouteTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}
	return m.refreshInstanceKey(ctx, sess.lastHeartbeat.Load())
}

func (m *Manager) refreshRouteAndInstance(ctx context.Context, sess *NodeSession, nowMs int64) error {
	if m.opts.Redis == nil {
		return nil
	}
	routeKey := RedisKeyRoutePrefix + sess.NodeUUID
	pipe := m.opts.Redis.Pipeline()
	pipe.HSet(ctx, routeKey,
		"gateway_id", m.opts.GatewayID,
		"internal_grpc_addr", m.opts.InternalAdvertiseAddr,
		"connected_at", sess.ConnectedAtMs,
		"conn_epoch", sess.ConnEpoch,
		"last_heartbeat_ms", nowMs,
	)
	pipe.Expire(ctx, routeKey, m.opts.RouteTTL)
	_, err := pipe.Exec(ctx)
	if err != nil {
		return err
	}
	return m.refreshInstanceKey(ctx, nowMs)
}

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

func (m *Manager) nextEpoch() string {
	seq := m.epochSeq.Add(1)
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%d-%d-%s", time.Now().UnixMilli(), seq, hex.EncodeToString(rnd[:]))
}

func (m *Manager) nextConnID() string {
	return "c-" + strconv.FormatUint(m.connSeq.Add(1), 10)
}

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

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// PreHandshakenCreds adapts already-mTLS-handshaken *uplinkConn instances into gRPC TransportCredentials.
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

// NewGRPCServer constructs a gRPC server configured with PreHandshakenCreds for mTLS uplink connections.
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

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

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
