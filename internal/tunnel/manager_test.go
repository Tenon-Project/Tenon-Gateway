package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"tenon/gateway/internal/events"
	"tenon/gateway/internal/pki"
	commonv1 "tenon/gateway/pkg/tenonproto/tenon/common/v1"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

type tunnelPKI struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPool    *x509.CertPool
	caPEM     []byte
	serverCrt tls.Certificate
}

func makeTunnelPKI(t *testing.T, extraLocalDNS ...string) *tunnelPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Tenon Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "tenon-gateway"},
		DNSNames:     append([]string{"localhost"}, extraLocalDNS...),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	srvCrt, _ := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	return &tunnelPKI{caCert: caCert, caKey: caKey, caPool: caPool, caPEM: caPEM, serverCrt: srvCrt}
}

func (b *tunnelPKI) issueNodeCert(t *testing.T, serial int64, nodeUUID string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse("spiffe://tenon.local/node/" + nodeUUID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: nodeUUID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{u},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, b.caCert, &key.PublicKey, b.caKey)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	crt, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return crt
}

type mockReverseFileSrv struct {
	nodev1.UnimplementedFileServiceServer
}

func (m *mockReverseFileSrv) List(_ context.Context, req *nodev1.FileListRequest) (*nodev1.FileListResponse, error) {
	return &nodev1.FileListResponse{Ok: true, Path: req.Path}, nil
}

func TestDualTunnelLifecycleReverseBindAndCRLRevoke(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	bundle := makeTunnelPKI(t)
	nodeA := "11111111-1111-1111-1111-111111111111"
	nodeB := "22222222-2222-2222-2222-222222222222"
	certA := bundle.issueNodeCert(t, 0x11, nodeA)
	certB := bundle.issueNodeCert(t, 0x22, nodeB)

	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/node/renew-cert" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Tenon-Gateway-Secret") != "gw-sec" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["node_uuid"] != nodeA {
			http.Error(w, "wrong node_uuid", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": 1,
			"data": map[string]any{
				"client_cert_pem": "NEW-CERT-PEM",
				"ca_chain_pem":    "CA-PEM",
				"serial_number":   "99",
				"expires_at":      "2027-01-01T00:00:00Z",
			},
		})
	}))
	defer panelSrv.Close()

	verifier := pki.NewVerifier(pki.Options{Redis: rdb})
	if err := verifier.SetCAPEM(bundle.caPEM); err != nil {
		t.Fatal(err)
	}
	verifier.SetServerCertificate(bundle.serverCrt)

	type presenceEvent struct {
		nodeUUID string
		online   bool
	}
	var presenceMu sync.Mutex
	var presenceEvents []presenceEvent

	evPub := events.NewPublisher(rdb, "gw-test")
	mgr := NewManager(Options{
		GatewayID:             "gw-test",
		InternalAdvertiseAddr: "127.0.0.1:9443",
		PanelInternalURL:      panelSrv.URL,
		InternalSecret:        "gw-sec",
		RouteTTL:              90 * time.Second,
		Redis:                 rdb,
		Events:                evPub,
		Verifier:              verifier,
		OnPresenceChange: func(_ context.Context, nu string, online bool) {
			presenceMu.Lock()
			presenceEvents = append(presenceEvents, presenceEvent{nodeUUID: nu, online: online})
			presenceMu.Unlock()
		},
	})
	verifier.SetRevokeHandler(mgr.Revoke)

	grpcSrv := NewGRPCServer(4 * 1024 * 1024)
	gatewayv1.RegisterNodeLifecycleServiceServer(grpcSrv, mgr)
	gatewayv1.RegisterNodeAsyncEventServiceServer(grpcSrv, mgr)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = mgr.ServeListener(ctx, ln, grpcSrv) }()
	defer grpcSrv.Stop()

	addr := ln.Addr().String()

	// Connect Uplink as nodeA
	clientTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      bundle.caPool,
		Certificates: []tls.Certificate{certA},
		ServerName:   "localhost",
	}
	uplinkCC, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer uplinkCC.Close()

	lc := gatewayv1.NewNodeLifecycleServiceClient(uplinkCC)
	var hdr metadata.MD
	hsResp, err := lc.Handshake(ctx, &gatewayv1.HandshakeRequest{
		NodeUuid:        nodeB, // Spoofed! Must be ignored in favor of cert nodeA
		NodeName:        "node-a",
		ProtocolVersion: 2,
	}, grpc.Header(&hdr))
	if err != nil || !hsResp.Ok {
		t.Fatalf("Handshake failed: resp=%+v err=%v", hsResp, err)
	}
	epochs := hdr.Get("x-tenon-conn-epoch")
	if len(epochs) == 0 || epochs[0] == "" {
		t.Fatalf("expected x-tenon-conn-epoch header, got %v", hdr)
	}
	connEpoch := epochs[0]

	// Route in Redis must use cert's nodeA, NOT spoofed nodeB
	routeMap, err := rdb.HGetAll(ctx, RedisKeyRoutePrefix+nodeA).Result()
	if err != nil || routeMap["conn_epoch"] != connEpoch || routeMap["gateway_id"] != "gw-test" {
		t.Fatalf("unexpected Redis route for nodeA: %v err=%v", routeMap, err)
	}
	if exists, _ := rdb.Exists(ctx, RedisKeyRoutePrefix+nodeB).Result(); exists != 0 {
		t.Fatal("spoofed nodeB must not have route in Redis")
	}

	// Heartbeat & config_stale
	_ = rdb.Set(ctx, RedisKeyConfigStalePrefix+nodeA, "1", time.Minute).Err()
	hbResp, err := lc.Heartbeat(ctx, &gatewayv1.HeartbeatRequest{NodeUuid: nodeB})
	if err != nil || !hbResp.Ok || !hbResp.ConfigStale {
		t.Fatalf("Heartbeat failed: %+v err=%v", hbResp, err)
	}

	// ReportInventory
	ack, err := lc.ReportInventory(ctx, &gatewayv1.ReportInventoryRequest{
		RefreshInfo: &gatewayv1.NodeRefreshInfo{Hostname: "host-a"},
	})
	if err != nil || !ack.Ok {
		t.Fatalf("ReportInventory failed: %+v err=%v", ack, err)
	}

	// RenewCertificate
	rcResp, err := lc.RenewCertificate(ctx, &gatewayv1.RenewCertificateRequest{
		CsrPem: []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----"),
	})
	if err != nil || !rcResp.Ok || string(rcResp.CertificatePem) != "NEW-CERT-PEM" {
		t.Fatalf("RenewCertificate failed: %+v err=%v", rcResp, err)
	}

	// ReportEvent ownership enforcement
	ae := gatewayv1.NewNodeAsyncEventServiceClient(uplinkCC)
	if _, err := ae.ReportEvent(ctx, &gatewayv1.AsyncNodeEvent{NodeUuid: nodeB, EventId: "bad"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for mismatched ReportEvent node_uuid, got %v", err)
	}
	if _, err := ae.ReportEvent(ctx, &gatewayv1.AsyncNodeEvent{NodeUuid: nodeA, EventId: "good"}); err != nil {
		t.Fatalf("expected ReportEvent for own nodeA to pass, got %v", err)
	}

	// Cross-node reverse spoof (certB using nodeA's connEpoch) must be closed immediately
	spoofTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      bundle.caPool,
		Certificates: []tls.Certificate{certB},
		ServerName:   "localhost",
	}
	spoofConn, err := tls.Dial("tcp", addr, spoofTLS)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(spoofConn, "TENON-REV-H2\n%s\n", connEpoch)
	_ = spoofConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	if _, err := spoofConn.Read(buf); err == nil {
		t.Fatal("expected cross-node spoofed reverse connection to be closed")
	}
	_ = spoofConn.Close()

	// Valid reverse downlink (certA + connEpoch) -> Gateway calls FileService.List on Node
	revConn, err := tls.Dial("tcp", addr, clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer revConn.Close()
	if _, err := fmt.Fprintf(revConn, "TENON-REV-H2\n%s\n", connEpoch); err != nil {
		t.Fatal(err)
	}

	nodeRevSrv := grpc.NewServer()
	nodev1.RegisterFileServiceServer(nodeRevSrv, &mockReverseFileSrv{})
	revServerLn := newSingleConnListener(revConn)
	go func() { _ = nodeRevSrv.Serve(revServerLn) }()
	defer nodeRevSrv.Stop()

	var gwToNodeCC *grpc.ClientConn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, cc, ok := mgr.GetReverseClientConn(nodeA)
		if ok && cc != nil {
			gwToNodeCC = cc
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if gwToNodeCC == nil {
		t.Fatal("reverse ClientConn was not bound in time")
	}

	fc := nodev1.NewFileServiceClient(gwToNodeCC)
	listResp, err := fc.List(ctx, &nodev1.FileListRequest{Path: "/etc"})
	if err != nil || !listResp.Ok || listResp.Path != "/etc" {
		t.Fatalf("reverse RPC FileService.List failed: %+v err=%v", listResp, err)
	}

	// CRL revocation kicks nodeA within 200ms
	startKick := time.Now()
	verifier.HandleCRLNotification(fmt.Sprintf(`{"serial":"11","node_uuid":"%s"}`, nodeA))
	for time.Now().Sub(startKick) < 200*time.Millisecond {
		if mgr.GetSession(nodeA) == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if mgr.GetSession(nodeA) != nil {
		t.Fatal("expected nodeA session to be disconnected within 200ms after CRL revocation")
	}
	if exists, _ := rdb.Exists(ctx, RedisKeyRoutePrefix+nodeA).Result(); exists != 0 {
		t.Fatal("expected Redis route for nodeA to be deleted on disconnect")
	}

	// Verify compare-and-delete (ReleaseRoute) requires matching gateway_id, conn_epoch, and owner_token
	_ = rdb.HSet(ctx, RedisKeyRoutePrefix+nodeA,
		"gateway_id", "gw-test",
		"conn_epoch", "newer-epoch",
		"owner_token", "newer-token",
	).Err()
	mgr.cleanupRouteAndPublishOffline(ctx, &NodeSession{NodeUUID: nodeA, ConnEpoch: connEpoch, OwnerToken: "old-token"}, "stale")
	if gotEpoch, _ := rdb.HGet(ctx, RedisKeyRoutePrefix+nodeA, "conn_epoch").Result(); gotEpoch != "newer-epoch" {
		t.Fatalf("expected newer-epoch to remain untouched, got %q", gotEpoch)
	}

	// Verify OnPresenceChange fired true on Handshake and false on disconnect
	presenceMu.Lock()
	gotPresence := append([]presenceEvent(nil), presenceEvents...)
	presenceMu.Unlock()
	if len(gotPresence) != 2 || gotPresence[0] != (presenceEvent{nodeUUID: nodeA, online: true}) || gotPresence[1] != (presenceEvent{nodeUUID: nodeA, online: false}) {
		t.Fatalf("unexpected OnPresenceChange sequence: %+v", gotPresence)
	}
}

func TestRouteOwnershipCASRefreshAndNoRecreateAfterRedisLoss(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	ctx := context.Background()
	mgrA := NewManager(Options{
		GatewayID:             "gateway-a",
		InternalAdvertiseAddr: "127.0.0.1:9443",
		RouteTTL:              60 * time.Second,
		Redis:                 rdb,
	})
	mgrB := NewManager(Options{
		GatewayID:             "gateway-b",
		InternalAdvertiseAddr: "127.0.0.1:9444",
		RouteTTL:              60 * time.Second,
		Redis:                 rdb,
	})

	nodeID := "33333333-3333-3333-3333-333333333333"
	sessA := &NodeSession{
		NodeUUID:      nodeID,
		ConnEpoch:     "epoch-a-1",
		OwnerToken:    "tok-a-1",
		ConnectedAtMs: 1000,
	}
	sessA.lastHeartbeat.Store(1000)

	// Both A and B observe priorOwner == "" at connection establishment; A finishes Handshake first.
	claimedA, err := mgrA.ClaimRoute(ctx, sessA, "")
	if err != nil || !claimedA {
		t.Fatalf("expected gateway-a ClaimRoute to succeed: claimed=%v err=%v", claimedA, err)
	}

	// B attempts to claim with stale observed priorOwner == "" -> MUST lose CAS without overwriting A!
	sessBStale := &NodeSession{
		NodeUUID:      nodeID,
		ConnEpoch:     "epoch-b-racing",
		OwnerToken:    "tok-b-racing",
		ConnectedAtMs: 1005,
	}
	claimedBStale, err := mgrB.ClaimRoute(ctx, sessBStale, "")
	if err != nil || claimedBStale {
		t.Fatalf("expected racing gateway-b ClaimRoute with stale priorOwner to fail: claimed=%v err=%v", claimedBStale, err)
	}

	owner, ok, err := mgrA.LookupRouteOwner(ctx, nodeID)
	if err != nil || !ok || owner.GatewayID != "gateway-a" || owner.OwnerToken != "tok-a-1" {
		t.Fatalf("expected gateway-a ownership preserved, got %+v ok=%v err=%v", owner, ok, err)
	}

	// Valid reconnect on B observes "tok-a-1" -> succeeds and transitions ownership to B.
	sessBNew := &NodeSession{
		NodeUUID:      nodeID,
		ConnEpoch:     "epoch-b-2",
		OwnerToken:    "tok-b-2",
		ConnectedAtMs: 2000,
	}
	sessBNew.lastHeartbeat.Store(2000)
	claimedBNew, err := mgrB.ClaimRoute(ctx, sessBNew, "tok-a-1")
	if err != nil || !claimedBNew {
		t.Fatalf("expected gateway-b ClaimRoute with observed tok-a-1 to succeed: claimed=%v err=%v", claimedBNew, err)
	}

	// Delayed heartbeat or release from A MUST NOT overwrite or delete B's new ownership (R06/R08).
	if refreshedOld, _ := mgrA.RefreshRoute(ctx, sessA, 2500); refreshedOld {
		t.Fatal("stale gateway-a RefreshRoute must not overwrite gateway-b ownership")
	}
	if releasedOld, _ := mgrA.ReleaseRoute(ctx, nodeID, "gateway-a", sessA.ConnEpoch, sessA.OwnerToken); releasedOld {
		t.Fatal("stale gateway-a ReleaseRoute must not delete gateway-b ownership")
	}

	// B's own heartbeat refreshes cleanly while key exists.
	if refreshedB, err := mgrB.RefreshRoute(ctx, sessBNew, 3000); err != nil || !refreshedB {
		t.Fatalf("expected gateway-b RefreshRoute to succeed: refreshed=%v err=%v", refreshedB, err)
	}

	// Simulate Redis restart / data loss: old heartbeat MUST NOT recreate missing ownership record!
	mr.FlushAll()
	if refreshedAfterFlush, _ := mgrB.RefreshRoute(ctx, sessBNew, 4000); refreshedAfterFlush {
		t.Fatal("RefreshRoute must fail after Redis flush instead of recreating ghost ownership")
	}
	if _, exists, _ := mgrB.LookupRouteOwner(ctx, nodeID); exists {
		t.Fatal("Redis route key must remain absent until a fresh Handshake occurs")
	}
}

type singleConnListener struct {
	conn net.Conn
	done chan struct{}
	used bool
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	return &singleConnListener{conn: c, done: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if !l.used {
		l.used = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

var _ = commonv1.Ack{}

func TestTelemetryOwnerRequiresMatchingVerifiedUplink(t *testing.T) {
	m := NewManager(Options{GatewayID: "gw"})
	node := "22222222-2222-2222-2222-222222222222"
	m.sessions[node] = &NodeSession{NodeUUID: node, ConnEpoch: "epoch", OwnerToken: "private", UplinkConnID: "current"}
	for _, id := range []string{"", "old"} {
		ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: pki.NodeAuthInfo{NodeUUID: node, ConnID: id}})
		if _, _, _, err := m.ResolveTelemetryOwner(ctx); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("stale or missing conn accepted: %q %v", id, err)
		}
	}
	if _, _, _, err := m.ResolveTelemetryOwner(context.Background()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unverified context accepted: %v", err)
	}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: pki.NodeAuthInfo{NodeUUID: node, ConnID: "current"}})
	gw, epoch, token, err := m.ResolveTelemetryOwner(ctx)
	if err != nil || gw != "gw" || epoch != "epoch" || token != "private" {
		t.Fatalf("valid owner not resolved: %v", err)
	}
	m.sessions[node] = &NodeSession{NodeUUID: node, ConnEpoch: "new", OwnerToken: "newprivate", UplinkConnID: "new"}
	if _, _, _, err := m.ResolveTelemetryOwner(ctx); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("old uplink resolved new owner: %v", err)
	}
}
