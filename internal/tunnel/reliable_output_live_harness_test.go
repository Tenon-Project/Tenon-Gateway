package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/redis/go-redis/v9"
	"net"
	"os"
	"path/filepath"
	"tenon/gateway/internal/events"
	"tenon/gateway/internal/pki"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
	"testing"
	"time"
)

// Opt-in isolated local test harness: real mTLS gateway -> actual private Unix-socket Redis.
// No network listener except loopback, no production configuration or credentials.
func TestReliableOutputLiveHarness(t *testing.T) {
	directory := os.Getenv("TENON_TEST_GATEWAY_HARNESS_DIR")
	socket := os.Getenv("TENON_TEST_REDIS_SOCKET")
	if directory == "" || socket == "" {
		t.Skip("explicit isolated harness directory and Redis socket required")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	node := os.Getenv("TENON_TEST_NODE_UUID")
	if node == "" {
		node = "11111111-1111-1111-1111-111111111111"
	}
	pkiBundle := makeTunnelPKI(t)
	cert := pkiBundle.issueNodeCert(t, 0x31, node)
	keyBytes, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"ca.pem": pkiBundle.caPEM,
		"client.pem":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		"client-key.pem": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(directory, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	redisClient := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	defer redisClient.Close()
	if err := redisClient.Ping(context.Background()).Err(); err != nil {
		t.Fatal(err)
	}
	verifier := pki.NewVerifier(pki.Options{Redis: redisClient})
	if err := verifier.SetCAPEM(pkiBundle.caPEM); err != nil {
		t.Fatal(err)
	}
	verifier.SetServerCertificate(pkiBundle.serverCrt)
	manager := NewManager(Options{GatewayID: "isolated-reliable-output-harness", Redis: redisClient,
		Events: events.NewPublisher(redisClient, "isolated-reliable-output-harness"), Verifier: verifier})
	verifier.SetRevokeHandler(manager.Revoke)
	srv := NewGRPCServer(4 * 1024 * 1024)
	gatewayv1.RegisterNodeAsyncEventServiceServer(srv, manager)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer srv.Stop()
	go func() { _ = manager.ServeListener(ctx, listener, srv) }()
	ready, _ := json.Marshal(map[string]string{"node_uuid": node, "address": listener.Addr().String()})
	if err := os.WriteFile(filepath.Join(directory, "ready.json"), ready, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(directory, "stop")); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("isolated reliable output harness timed out")
}
