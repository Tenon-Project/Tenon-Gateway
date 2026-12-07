package pki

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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc/peer"
)

type testPKIBundle struct {
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caPEM     []byte
	serverCrt tls.Certificate
}

func newTestPKIBundle(t *testing.T) *testPKIBundle {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Tenon Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "tenon-gateway"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCrt, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKIBundle{caCert: caCert, caKey: caKey, caPEM: caPEM, serverCrt: srvCrt}
}

func (b *testPKIBundle) signNodeCert(t *testing.T, serial int64, uris ...string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsedURIs := make([]*url.URL, 0, len(uris))
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsedURIs = append(parsedURIs, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "node-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         parsedURIs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, b.caCert, &key.PublicKey, b.caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, der
}

func TestVerifyPeerCertificateAndSPIFFEExtraction(t *testing.T) {
	bundle := newTestPKIBundle(t)
	v := NewVerifier(Options{})
	if err := v.SetCAPEM(bundle.caPEM); err != nil {
		t.Fatal(err)
	}

	nodeUUID := "11111111-2222-3333-4444-555555555555"
	validCert, validDER := bundle.signNodeCert(t, 0x101, "spiffe://tenon.local/node/"+nodeUUID)
	if err := v.VerifyPeerCertificate([][]byte{validDER}, nil); err != nil {
		t.Fatalf("expected valid cert to pass, got: %v", err)
	}
	gotUUID, err := ExtractSPIFFENodeUUID(validCert)
	if err != nil || gotUUID != nodeUUID {
		t.Fatalf("unexpected extracted UUID: %q err=%v", gotUUID, err)
	}

	// Missing SPIFFE SAN
	_, noSanDER := bundle.signNodeCert(t, 0x102)
	if err := v.VerifyPeerCertificate([][]byte{noSanDER}, nil); err == nil {
		t.Fatal("expected cert without SPIFFE SAN to fail")
	}

	// Wrong SPIFFE host
	_, wrongHostDER := bundle.signNodeCert(t, 0x103, "spiffe://evil.local/node/"+nodeUUID)
	if err := v.VerifyPeerCertificate([][]byte{wrongHostDER}, nil); err == nil {
		t.Fatal("expected cert with wrong SPIFFE host to fail")
	}

	// Conflicting SPIFFE SANs
	_, conflictDER := bundle.signNodeCert(t, 0x104,
		"spiffe://tenon.local/node/"+nodeUUID,
		"spiffe://tenon.local/node/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
	)
	if err := v.VerifyPeerCertificate([][]byte{conflictDER}, nil); err == nil {
		t.Fatal("expected cert with conflicting SPIFFE SANs to fail")
	}

	// Revoked serial check
	v.AddRevoked("0x0101", time.Now().Add(time.Hour))
	if err := v.VerifyPeerCertificate([][]byte{validDER}, nil); err == nil {
		t.Fatal("expected revoked cert to fail verification")
	}
}

func TestReloadCASourcesAndCRLFallbackAndPubSub(t *testing.T) {
	bundle := newTestPKIBundle(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	// 1. Test ReloadCA from file
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, bundle.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	vFile := NewVerifier(Options{CACertPath: caPath})
	if err := vFile.ReloadCA(context.Background()); err != nil {
		t.Fatalf("ReloadCA from file failed: %v", err)
	}

	// 2. Test ReloadCA from Redis sm:pki:active_ca_pem
	if err := rdb.Set(context.Background(), RedisKeyActiveCAPEM, string(bundle.caPEM), 0).Err(); err != nil {
		t.Fatal(err)
	}
	vRedis := NewVerifier(Options{Redis: rdb})
	if err := vRedis.ReloadCA(context.Background()); err != nil {
		t.Fatalf("ReloadCA from Redis failed: %v", err)
	}

	// 3. Test ReloadCA from Django HTTP GET /api/auth/node/ca
	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/auth/node/ca" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Tenon-Gateway-Secret") != "gw-secret" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"ca_cert_pem": string(bundle.caPEM)})
	}))
	defer panelSrv.Close()

	vHTTP := NewVerifier(Options{
		PanelInternalURL: panelSrv.URL,
		InternalSecret:   "gw-secret",
	})
	if err := vHTTP.ReloadCA(context.Background()); err != nil {
		t.Fatalf("ReloadCA from panel HTTP failed: %v", err)
	}

	// 4. Test CRL Sync + PubSub notification callback
	var mu sync.Mutex
	var events []RevocationEvent
	vCRL := NewVerifier(Options{
		Redis: rdb,
		OnRevoke: func(ev RevocationEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})

	future := float64(time.Now().Add(time.Hour).Unix())
	past := float64(time.Now().Add(-time.Hour).Unix())
	if err := rdb.ZAdd(context.Background(), RedisKeyCRL,
		redis.Z{Score: future, Member: "00ab12"},
		redis.Z{Score: past, Member: "deadbeef"},
	).Err(); err != nil {
		t.Fatal(err)
	}

	if err := vCRL.SyncCRL(context.Background()); err != nil {
		t.Fatalf("SyncCRL failed: %v", err)
	}
	if !vCRL.IsSerialRevoked("AB:12") {
		t.Fatal("expected normalized serial AB:12 to be revoked")
	}
	if vCRL.IsSerialRevoked("deadbeef") {
		t.Fatal("expected expired CRL entry to be ignored")
	}

	vCRL.HandleCRLNotification(fmt.Sprintf(`{"serial":"00ff","node_uuid":"11111111-1111-1111-1111-111111111111","expires_at":%d}`, time.Now().Add(time.Hour).Unix()))
	if !vCRL.IsSerialRevoked("ff") {
		t.Fatal("expected ff to be revoked via notification")
	}
	vCRL.HandleCRLNotification(`{"node_uuid":"11111111-1111-1111-1111-111111111111","serial_numbers":["00ee","dd"]}`)
	if !vCRL.IsSerialRevoked("ee") || !vCRL.IsSerialRevoked("dd") {
		t.Fatal("expected ee and dd to be revoked via serial_numbers array notification")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) < 2 {
		t.Fatalf("expected revocation callbacks from SyncCRL and HandleCRLNotification, got %d", len(events))
	}
}

func TestNodeUUIDFromContext(t *testing.T) {
	ctx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: &NodeAuthInfo{
			NodeUUID:   "11111111-1111-1111-1111-111111111111",
			CertSerial: "abc",
		},
	})
	uuid, ok := NodeUUIDFromContext(ctx)
	if !ok || uuid != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("unexpected NodeUUIDFromContext: %q ok=%v", uuid, ok)
	}
	serial, ok := CertSerialFromContext(ctx)
	if !ok || serial != "abc" {
		t.Fatalf("unexpected CertSerialFromContext: %q ok=%v", serial, ok)
	}
}
