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
	// RedisKeyActiveCAPEM holds the active CA bundle PEM in Redis.
	RedisKeyActiveCAPEM = "sm:pki:active_ca_pem"
	// RedisKeyCRL is the Redis ZSet storing revoked certificate serials scored by expiry timestamp.
	RedisKeyCRL = "sm:pki:crl"
	// RedisChannelCRLNotify is the Redis PubSub channel for immediate revocation notifications.
	RedisChannelCRLNotify = "sm:pki:crl:notify"

	spiffeScheme = "spiffe"
	spiffeHost   = "tenon.local"
	spiffePrefix = "/node/"
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// RevocationEvent describes a certificate revocation received from Redis CRL sync or PubSub.
type RevocationEvent struct {
	Serial    string `json:"serial"`
	NodeUUID  string `json:"node_uuid,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// NodeAuthInfo implements credentials.AuthInfo for pre-handshaken mTLS connections.
type NodeAuthInfo struct {
	credentials.CommonAuthInfo
	NodeUUID   string
	CertSerial string
	ConnID     string
	TLSState   tls.ConnectionState
}

// AuthType returns "tls" to match gRPC TLS credentials semantics.
func (NodeAuthInfo) AuthType() string {
	return "tls"
}

// Options configures the mTLS PKI verifier.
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

// Verifier enforces TLS 1.3 mTLS verification, SPIFFE SAN extraction, dynamic CA reloading,
// and in-memory CRL checking backed by Redis ZSet + PubSub.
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

// NewVerifier initializes a PKI Verifier. Callers should call ReloadCA and SyncCRL before serving.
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

// SetRevokeHandler registers or replaces the revocation callback invoked when CRL entries arrive.
func (v *Verifier) SetRevokeHandler(fn func(RevocationEvent)) {
	v.onRevokeMu.Lock()
	defer v.onRevokeMu.Unlock()
	v.onRevoke = fn
}

// SetCAPEM sets the trusted CA pool directly from PEM bytes (primarily for tests or static bootstrap).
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

// SetServerCertificate sets the server TLS certificate directly in memory (useful in tests).
func (v *Verifier) SetServerCertificate(cert tls.Certificate) {
	v.certMu.Lock()
	v.serverCrt = &cert
	v.certMu.Unlock()
}

// ReloadServerCertificate reloads the server cert/key pair from disk if configured.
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

// ReloadCA loads CA certificates from (1) GATEWAY_CA_CERT_PATH, (2) Redis sm:pki:active_ca_pem,
// or (3) Django GET /api/auth/node/ca.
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

// TLSConfig builds a TLS 1.3 mTLS server config with dynamic CA & CRL verification.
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

// VerifyPeerCertificate verifies the client certificate chain against the live CA pool,
// ensures valid spiffe://tenon.local/node/<uuid> SAN, and rejects revoked serial numbers.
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

// ExtractSPIFFENodeUUID extracts and validates spiffe://tenon.local/node/<node_uuid> from URI SANs.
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

// NodeUUIDFromContext extracts the verified node_uuid from gRPC peer TLS / NodeAuthInfo.
// It never trusts any request payload field.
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

// CertSerialFromContext extracts the normalized leaf certificate serial number from gRPC peer context.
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

// NormalizeBigIntSerial returns canonical lowercase hex serial without leading zeros.
func NormalizeBigIntSerial(serial *big.Int) string {
	if serial == nil {
		return ""
	}
	return NormalizeSerial(serial.Text(16))
}

// NormalizeSerial normalizes hex serial strings (strips colons, spaces, 0x prefix, leading zeros).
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

// IsRevoked checks whether the given serial number is currently revoked in memory.
func (v *Verifier) IsRevoked(serial *big.Int) bool {
	norm := NormalizeBigIntSerial(serial)
	if norm == "" {
		return false
	}
	return v.IsSerialRevoked(norm)
}

// IsSerialRevoked checks whether a normalized or raw serial string is revoked.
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

// AddRevoked inserts or updates a revoked serial in memory.
func (v *Verifier) AddRevoked(serial string, expiresAt time.Time) {
	norm := NormalizeSerial(serial)
	if norm == "" {
		return
	}
	v.crlMu.Lock()
	v.crl[norm] = expiresAt
	v.crlMu.Unlock()
}

// SyncCRL reconciles the full in-memory CRL from Redis ZSet sm:pki:crl.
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

// StartSyncLoops launches background CRL PubSub listener, periodic CRL reconciliation (60s),
// and periodic CA/server-cert reload until ctx is cancelled.
func (v *Verifier) StartSyncLoops(ctx context.Context) {
	if v.opts.Redis != nil {
		go v.runCRLPubSub(ctx)
	}
	go v.runReconcileLoop(ctx)
}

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

func (v *Verifier) runCRLPubSub(ctx context.Context) {
	backoff := 200 * time.Millisecond
	for {
		if ctx.Err() != nil || v.closed.Load() {
			return
		}
		pubsub := v.opts.Redis.Subscribe(ctx, RedisChannelCRLNotify)
		ch := pubsub.Channel()
		// Reconcile once right after subscribing to close any race window.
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

// HandleCRLNotification processes a single CRL PubSub message, updates the in-memory CRL,
// and triggers the revocation callback synchronously so active connections close immediately.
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

func (v *Verifier) dispatchRevoke(ev RevocationEvent) {
	v.onRevokeMu.RLock()
	fn := v.onRevoke
	v.onRevokeMu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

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
	// Support "<node_uuid>:<serial>" or plain "<serial>"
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

func unixScoreToTime(ts int64, score float64) time.Time {
	val := ts
	if val == 0 && score > 0 {
		val = int64(score)
	}
	if val <= 0 {
		return time.Time{}
	}
	// Interpret >= 1e12 as milliseconds.
	if val >= 1_000_000_000_000 {
		return time.UnixMilli(val)
	}
	if parsed, err := strconv.ParseInt(strconv.FormatInt(val, 10), 10, 64); err == nil {
		return time.Unix(parsed, 0)
	}
	return time.Time{}
}
