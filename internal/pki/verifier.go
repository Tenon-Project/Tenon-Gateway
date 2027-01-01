// Package pki 实现网关节点的 mTLS PKI 校验：TLS 1.3 双向认证、SPIFFE SAN
// 节点身份提取、CA 动态重载（文件 → Redis → Panel 三级回落）、基于 Redis
// ZSet + PubSub 的内存 CRL 撤销检查，以及证书指纹到节点身份的绑定。
package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

const (
	// RedisKeyActiveCAPEM 保存在 Redis 中的当前生效 CA 证书包 PEM。
	RedisKeyActiveCAPEM = "sm:pki:active_ca_pem"
	// RedisKeyCRL 是存储已撤销证书序列号的 Redis ZSet，score 为过期时间戳。
	RedisKeyCRL = "sm:pki:crl"
	// RedisChannelCRLNotify 是用于即时撤销通知的 Redis PubSub 频道。
	RedisChannelCRLNotify = "sm:pki:crl:notify"

	spiffeScheme = "spiffe"
	spiffeHost   = "tenon.local"
	spiffePrefix = "/node/"
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// RevocationEvent 描述从 Redis CRL 同步或 PubSub 收到的证书撤销事件。
type RevocationEvent struct {
	Serial    string `json:"serial"`
	NodeUUID  string `json:"node_uuid,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// NodeAuthInfo 为预握手 mTLS 连接实现 credentials.AuthInfo。
type NodeAuthInfo struct {
	credentials.CommonAuthInfo
	NodeUUID   string
	CertSerial string
	ConnID     string
	TLSState   tls.ConnectionState
}

// AuthType 返回 "tls"，与 gRPC TLS 凭据语义保持一致。
func (NodeAuthInfo) AuthType() string {
	return "tls"
}

// Options 配置 mTLS PKI 校验器。
type Options struct {
	CACertPath       string
	TLSCertPath      string
	TLSKeyPath       string
	PanelInternalURL string
	InternalSecret   string
	Redis            redis.UniversalClient
	HTTPClient       *http.Client
	CRLSyncInterval  time.Duration
	CAReloadInterval time.Duration
	OnRevoke         func(RevocationEvent)
}

// Verifier 强制 TLS 1.3 mTLS 校验、SPIFFE SAN 提取、CA 动态重载，
// 以及由 Redis ZSet + PubSub 支撑的内存 CRL 检查。
type Verifier struct {
	opts       Options
	httpClient *http.Client

	caMu   sync.RWMutex
	caPool *x509.CertPool
	caPEM  []byte

	certMu    sync.RWMutex
	serverCrt *tls.Certificate

	crlMu sync.RWMutex
	crl   map[string]time.Time

	onRevokeMu sync.RWMutex
	onRevoke   func(RevocationEvent)

	closed atomic.Bool
}

// NewVerifier 初始化 PKI 校验器。调用方应在对外服务前调用 ReloadCA 与 SyncCRL。
func NewVerifier(opts Options) *Verifier {
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	if opts.CRLSyncInterval <= 0 {
		opts.CRLSyncInterval = 60 * time.Second
	}
	if opts.CAReloadInterval <= 0 {
		opts.CAReloadInterval = 60 * time.Second
	}
	return &Verifier{
		opts:       opts,
		httpClient: hc,
		crl:        make(map[string]time.Time),
		onRevoke:   opts.OnRevoke,
	}
}

// SetRevokeHandler 注册或替换 CRL 条目到达时触发的撤销回调。
func (v *Verifier) SetRevokeHandler(fn func(RevocationEvent)) {
	v.onRevokeMu.Lock()
	defer v.onRevokeMu.Unlock()
	v.onRevoke = fn
}

// SetCAPEM 直接从 PEM 字节设置受信 CA 池（主要用于测试或静态引导）。
func (v *Verifier) SetCAPEM(pemBytes []byte) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("no valid CA certificates found in PEM")
	}
	v.caMu.Lock()
	v.caPool = pool
	v.caPEM = append([]byte(nil), pemBytes...)
	v.caMu.Unlock()
	return nil
}

// SetServerCertificate 直接在内存中设置服务端 TLS 证书（测试场景有用）。
func (v *Verifier) SetServerCertificate(cert tls.Certificate) {
	v.certMu.Lock()
	v.serverCrt = &cert
	v.certMu.Unlock()
}

// ReloadServerCertificate 在配置了证书路径时从磁盘重载服务端证书/密钥对。
func (v *Verifier) ReloadServerCertificate() error {
	if v.opts.TLSCertPath == "" || v.opts.TLSKeyPath == "" {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(v.opts.TLSCertPath, v.opts.TLSKeyPath)
	if err != nil {
		return fmt.Errorf("load server tls keypair: %w", err)
	}
	v.SetServerCertificate(cert)
	return nil
}

// ReloadCA 按以下优先级加载 CA 证书：(1) GATEWAY_CA_CERT_PATH 文件、
// (2) Redis sm:pki:active_ca_pem、(3) Django GET /api/auth/node/ca。
func (v *Verifier) ReloadCA(ctx context.Context) error {
	var errs []string

	if v.opts.CACertPath != "" {
		pemBytes, err := os.ReadFile(v.opts.CACertPath)
		if err == nil && len(pemBytes) > 0 {
			if err := v.SetCAPEM(pemBytes); err == nil {
				return nil
			} else {
				errs = append(errs, fmt.Sprintf("file %s: %v", v.opts.CACertPath, err))
			}
		} else if err != nil {
			errs = append(errs, fmt.Sprintf("read %s: %v", v.opts.CACertPath, err))
		}
	}

	if v.opts.Redis != nil {
		pemStr, err := v.opts.Redis.Get(ctx, RedisKeyActiveCAPEM).Result()
		if err == nil && strings.TrimSpace(pemStr) != "" {
			if err := v.SetCAPEM([]byte(pemStr)); err == nil {
				return nil
			} else {
				errs = append(errs, fmt.Sprintf("redis %s: %v", RedisKeyActiveCAPEM, err))
			}
		} else if err != nil && !errors.Is(err, redis.Nil) {
			errs = append(errs, fmt.Sprintf("redis get %s: %v", RedisKeyActiveCAPEM, err))
		}
	}

	if v.opts.PanelInternalURL != "" {
		pemBytes, err := v.fetchCAFromPanel(ctx)
		if err == nil && len(pemBytes) > 0 {
			if err := v.SetCAPEM(pemBytes); err == nil {
				return nil
			} else {
				errs = append(errs, fmt.Sprintf("panel ca: %v", err))
			}
		} else if err != nil {
			errs = append(errs, fmt.Sprintf("panel fetch: %v", err))
		}
	}

	if len(errs) == 0 {
		return errors.New("no CA source configured")
	}
	return fmt.Errorf("reload CA failed: %s", strings.Join(errs, "; "))
}

// fetchCAFromPanel 从 Panel 内部接口拉取 CA PEM；兼容裸 PEM 与多种 JSON 信封形状。
func (v *Verifier) fetchCAFromPanel(ctx context.Context) ([]byte, error) {
	reqURL := strings.TrimRight(v.opts.PanelInternalURL, "/") + "/api/auth/node/ca"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if v.opts.InternalSecret != "" {
		req.Header.Set("X-Tenon-Gateway-Secret", v.opts.InternalSecret)
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "{") {
		var envelope struct {
			CACertPEM string `json:"ca_cert_pem"`
			CAPEM     string `json:"ca_pem"`
			Data      struct {
				CACertPEM string `json:"ca_cert_pem"`
				CAPEM     string `json:"ca_pem"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &envelope); err == nil {
			for _, candidate := range []string{envelope.CACertPEM, envelope.CAPEM, envelope.Data.CACertPEM, envelope.Data.CAPEM} {
				if strings.TrimSpace(candidate) != "" {
					return []byte(candidate), nil
				}
			}
		}
	}
	return body, nil
}

// TLSConfig 构造带动态 CA 与 CRL 校验的 TLS 1.3 mTLS 服务端配置。
func (v *Verifier) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			v.certMu.RLock()
			crt := v.serverCrt
			v.certMu.RUnlock()
			if crt == nil {
				return nil, errors.New("server TLS certificate not loaded")
			}
			return crt, nil
		},
		VerifyPeerCertificate: v.VerifyPeerCertificate,
		NextProtos:            []string{"h2"},
	}
}

// VerifyPeerCertificate 对照实时 CA 池校验客户端证书链，确保存在合法的
// spiffe://tenon.local/node/<uuid> SAN，并拒绝已撤销的序列号。
func (v *Verifier) VerifyPeerCertificate(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	if len(rawCerts) == 0 {
		return errors.New("missing client certificate")
	}

	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return fmt.Errorf("parse client certificate: %w", err)
		}
		certs = append(certs, cert)
	}

	leaf := certs[0]
	v.caMu.RLock()
	pool := v.caPool
	v.caMu.RUnlock()
	if pool == nil {
		return errors.New("CA certificate pool not initialized")
	}

	intermediates := x509.NewCertPool()
	for _, ic := range certs[1:] {
		intermediates.AddCert(ic)
	}

	verifyOpts := x509.VerifyOptions{
		Roots:         pool,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := leaf.Verify(verifyOpts); err != nil {
		return fmt.Errorf("client certificate verification failed: %w", err)
	}

	if _, err := ExtractSPIFFENodeUUID(leaf); err != nil {
		return err
	}

	if v.IsRevoked(leaf.SerialNumber) {
		return fmt.Errorf("client certificate serial %s is revoked", NormalizeBigIntSerial(leaf.SerialNumber))
	}

	return nil
}

// ExtractSPIFFENodeUUID 从 URI SAN 中提取并校验 spiffe://tenon.local/node/<node_uuid>。
func ExtractSPIFFENodeUUID(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("certificate is nil")
	}
	var extracted string
	for _, uri := range cert.URIs {
		nodeUUID, ok := parseSPIFFENodeURI(uri)
		if !ok {
			continue
		}
		if extracted != "" && extracted != nodeUUID {
			return "", errors.New("conflicting SPIFFE node_uuid URI SANs")
		}
		extracted = nodeUUID
	}
	if extracted == "" {
		return "", errors.New("certificate missing valid spiffe://tenon.local/node/<uuid> URI SAN")
	}
	return extracted, nil
}

// parseSPIFFENodeURI 解析单个 URI SAN 是否为合法的节点 SPIFFE ID；不合法返回 false。
func parseSPIFFENodeURI(uri *url.URL) (string, bool) {
	if uri == nil || !strings.EqualFold(uri.Scheme, spiffeScheme) || !strings.EqualFold(uri.Host, spiffeHost) {
		return "", false
	}
	if !strings.HasPrefix(uri.Path, spiffePrefix) {
		return "", false
	}
	nodeUUID := strings.TrimPrefix(uri.Path, spiffePrefix)
	if nodeUUID == "" || strings.Contains(nodeUUID, "/") || !uuidRegex.MatchString(nodeUUID) {
		return "", false
	}
	return strings.ToLower(nodeUUID), true
}

// NodeUUIDFromContext 从 gRPC peer TLS / NodeAuthInfo 中提取已校验的 node_uuid。
// 绝不信任任何请求载荷字段。
func NodeUUIDFromContext(ctx context.Context) (string, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.AuthInfo == nil {
		return "", false
	}
	switch info := p.AuthInfo.(type) {
	case NodeAuthInfo:
		if info.NodeUUID == "" {
			return "", false
		}
		return info.NodeUUID, true
	case *NodeAuthInfo:
		if info == nil || info.NodeUUID == "" {
			return "", false
		}
		return info.NodeUUID, true
	case credentials.TLSInfo:
		return nodeUUIDFromTLSState(info.State)
	case *credentials.TLSInfo:
		if info == nil {
			return "", false
		}
		return nodeUUIDFromTLSState(info.State)
	default:
		return "", false
	}
}

// CertSerialFromContext 从 gRPC peer 上下文提取归一化的叶子证书序列号。
func CertSerialFromContext(ctx context.Context) (string, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.AuthInfo == nil {
		return "", false
	}
	switch info := p.AuthInfo.(type) {
	case NodeAuthInfo:
		return info.CertSerial, info.CertSerial != ""
	case *NodeAuthInfo:
		if info == nil {
			return "", false
		}
		return info.CertSerial, info.CertSerial != ""
	case credentials.TLSInfo:
		if len(info.State.PeerCertificates) == 0 {
			return "", false
		}
		return NormalizeBigIntSerial(info.State.PeerCertificates[0].SerialNumber), true
	case *credentials.TLSInfo:
		if info == nil || len(info.State.PeerCertificates) == 0 {
			return "", false
		}
		return NormalizeBigIntSerial(info.State.PeerCertificates[0].SerialNumber), true
	default:
		return "", false
	}
}

// nodeUUIDFromTLSState 从 TLS 连接状态的对端证书中提取节点 UUID。
func nodeUUIDFromTLSState(state tls.ConnectionState) (string, bool) {
	if len(state.PeerCertificates) == 0 {
		return "", false
	}
	nodeUUID, err := ExtractSPIFFENodeUUID(state.PeerCertificates[0])
	if err != nil {
		return "", false
	}
	return nodeUUID, true
}

// NormalizeBigIntSerial 返回无前导零的小写十六进制规范序列号。
func NormalizeBigIntSerial(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	return NormalizeSerial(serial.Text(16))
}

// NormalizeSerial 归一化十六进制序列号字符串（去冒号、空格、0x 前缀与前导零）。
func NormalizeSerial(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "0x")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	if s == "" {
		return ""
	}
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// IsRevoked 检查给定序列号当前是否在内存 CRL 中被撤销。
func (v *Verifier) IsRevoked(serial *big.Int) bool {
	norm := NormalizeBigIntSerial(serial)
	if norm == "" {
		return false
	}
	return v.IsSerialRevoked(norm)
}

// IsSerialRevoked 检查归一化或原始序列号字符串是否已被撤销（过期条目视为未撤销）。
func (v *Verifier) IsSerialRevoked(rawSerial string) bool {
	norm := NormalizeSerial(rawSerial)
	if norm == "" {
		return false
	}
	now := time.Now()
	v.crlMu.RLock()
	exp, ok := v.crl[norm]
	v.crlMu.RUnlock()
	if !ok {
		return false
	}
	if !exp.IsZero() && now.After(exp) {
		return false
	}
	return true
}

// AddRevoked 在内存中插入或更新一条已撤销序列号（含过期时间）。
func (v *Verifier) AddRevoked(serial string, expiresAt time.Time) {
	norm := NormalizeSerial(serial)
	if norm == "" {
		return
	}
	v.crlMu.Lock()
	v.crl[norm] = expiresAt
	v.crlMu.Unlock()
}

// SyncCRL 从 Redis ZSet sm:pki:crl 全量对账内存 CRL：过期条目剔除，
// 新出现的撤销序列触发回调（用于立即断开对应活跃连接）。
func (v *Verifier) SyncCRL(ctx context.Context) error {
	if v.opts.Redis == nil {
		return nil
	}
	now := time.Now()
	entries, err := v.opts.Redis.ZRangeWithScores(ctx, RedisKeyCRL, 0, -1).Result()
	if err != nil {
		return fmt.Errorf("zrange %s: %w", RedisKeyCRL, err)
	}

	next := make(map[string]time.Time, len(entries))
	var newlyRevoked []RevocationEvent

	v.crlMu.RLock()
	prev := v.crl
	v.crlMu.RUnlock()

	for _, z := range entries {
		memberStr, _ := z.Member.(string)
		ev := parseRevocationPayload(memberStr, z.Score)
		if ev.Serial == "" {
			continue
		}
		exp := unixScoreToTime(ev.ExpiresAt, z.Score)
		if !exp.IsZero() && now.After(exp) {
			continue
		}
		next[ev.Serial] = exp
		if _, existed := prev[ev.Serial]; !existed {
			newlyRevoked = append(newlyRevoked, ev)
		}
	}

	v.crlMu.Lock()
	v.crl = next
	v.crlMu.Unlock()

	for _, ev := range newlyRevoked {
		v.dispatchRevoke(ev)
	}
	return nil
}

// StartSyncLoops 启动后台 CRL PubSub 监听、周期性 CRL 对账与 CA/服务端证书
// 周期重载，直到 ctx 取消。
func (v *Verifier) StartSyncLoops(ctx context.Context) {
	if v.opts.Redis != nil {
		go v.runCRLPubSub(ctx)
	}
	go v.runReconcileLoop(ctx)
}

// runReconcileLoop 按各自周期执行 CRL 对账与 CA/服务端证书重载。
func (v *Verifier) runReconcileLoop(ctx context.Context) {
	crlTicker := time.NewTicker(v.opts.CRLSyncInterval)
	caTicker := time.NewTicker(v.opts.CAReloadInterval)
	defer crlTicker.Stop()
	defer caTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-crlTicker.C:
			_ = v.SyncCRL(ctx)
		case <-caTicker.C:
			_ = v.ReloadCA(ctx)
			_ = v.ReloadServerCertificate()
		}
	}
}

// runCRLPubSub 监听 CRL 撤销通知频道；断线后指数退避重连（上限 5s），
// 每次重订阅后立即全量对账一次，消除订阅窗口内的竞态。
func (v *Verifier) runCRLPubSub(ctx context.Context) {
	backoff := 200 * time.Millisecond
	for {
		if ctx.Err() != nil || v.closed.Load() {
			return
		}
		pubsub := v.opts.Redis.Subscribe(ctx, RedisChannelCRLNotify)
		ch := pubsub.Channel()
		// 订阅完成后立即全量对账一次，消除订阅窗口内的竞态。
		_ = v.SyncCRL(ctx)

		connected := true
		for connected {
			select {
			case <-ctx.Done():
				_ = pubsub.Close()
				return
			case msg, ok := <-ch:
				if !ok {
					connected = false
					break
				}
				v.HandleCRLNotification(msg.Payload)
			}
		}
		_ = pubsub.Close()

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 5*time.Second {
				backoff *= 2
			}
		}
	}
}

// HandleCRLNotification 处理单条 CRL PubSub 消息：更新内存 CRL，并同步触发
// 撤销回调，使活跃连接立即关闭。支持单序列号与批量序列号两种载荷。
func (v *Verifier) HandleCRLNotification(payload string) {
	trimmed := strings.TrimSpace(payload)
	if strings.HasPrefix(trimmed, "{") {
		var multi struct {
			Serial        string   `json:"serial"`
			SerialNumbers []string `json:"serial_numbers"`
			NodeUUID      string   `json:"node_uuid"`
			ExpiresAt     int64    `json:"expires_at"`
		}
		if err := json.Unmarshal([]byte(trimmed), &multi); err == nil && len(multi.SerialNumbers) > 0 {
			nodeUUID := strings.ToLower(strings.TrimSpace(multi.NodeUUID))
			exp := time.Now().Add(24 * time.Hour)
			if multi.ExpiresAt > 0 {
				exp = unixScoreToTime(multi.ExpiresAt, 0)
			}
			for _, rawSer := range multi.SerialNumbers {
				ser := NormalizeSerial(rawSer)
				if ser == "" {
					continue
				}
				v.AddRevoked(ser, exp)
				v.dispatchRevoke(RevocationEvent{Serial: ser, NodeUUID: nodeUUID, ExpiresAt: multi.ExpiresAt})
			}
			return
		}
	}

	ev := parseRevocationPayload(payload, 0)
	if ev.Serial == "" && ev.NodeUUID == "" {
		return
	}
	if ev.Serial != "" {
		exp := time.Now().Add(24 * time.Hour)
		if ev.ExpiresAt > 0 {
			exp = unixScoreToTime(ev.ExpiresAt, 0)
		}
		v.AddRevoked(ev.Serial, exp)
	}
	v.dispatchRevoke(ev)
}

// dispatchRevoke 在回调已注册时同步派发撤销事件。
func (v *Verifier) dispatchRevoke(ev RevocationEvent) {
	v.onRevokeMu.RLock()
	fn := v.onRevoke
	v.onRevokeMu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

// parseRevocationPayload 解析撤销载荷：JSON 对象、"<node_uuid>:<serial>" 或裸序列号/UUID，
// 并在缺少过期时间时以 ZSet score 兜底。
func parseRevocationPayload(raw string, score float64) RevocationEvent {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return RevocationEvent{}
	}
	var ev RevocationEvent
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &ev); err == nil {
			ev.Serial = NormalizeSerial(ev.Serial)
			ev.NodeUUID = strings.ToLower(strings.TrimSpace(ev.NodeUUID))
			if ev.ExpiresAt == 0 && score > 0 {
				ev.ExpiresAt = int64(score)
			}
			return ev
		}
	}
	// 兼容 "<node_uuid>:<serial>" 或裸 "<serial>" 两种形态。
	if parts := strings.SplitN(trimmed, ":", 2); len(parts) == 2 && uuidRegex.MatchString(strings.TrimSpace(parts[0])) {
		ev.NodeUUID = strings.ToLower(strings.TrimSpace(parts[0]))
		ev.Serial = NormalizeSerial(parts[1])
	} else if uuidRegex.MatchString(trimmed) {
		ev.NodeUUID = strings.ToLower(trimmed)
	} else {
		ev.Serial = NormalizeSerial(trimmed)
	}
	if score > 0 {
		ev.ExpiresAt = int64(score)
	}
	return ev
}

// unixScoreToTime 把时间戳转为 time.Time：≥1e12 视为毫秒，否则按秒解释。
func unixScoreToTime(ts int64, score float64) time.Time {
	val := ts
	if val == 0 && score > 0 {
		val = int64(score)
	}
	if val <= 0 {
		return time.Time{}
	}
	if val >= 1_000_000_000_000 {
		return time.UnixMilli(val)
	}
	if parsed, err := strconv.ParseInt(strconv.FormatInt(val, 10), 10, 64); err == nil {
		return time.Unix(parsed, 0)
	}
	return time.Time{}
}
