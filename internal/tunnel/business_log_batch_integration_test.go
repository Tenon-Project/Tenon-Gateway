package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"tenon/gateway/internal/events"
	"tenon/gateway/internal/pki"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
)

// The companion Python fixture produces envelopes with the actual node SDK
// and consumes the retained batches with the panel worker after this returns.
func TestBusinessLogLoopback(t *testing.T) {
	path := os.Getenv("TENON_LOCAL_LOG_BATCH_FILE")
	port := os.Getenv("TENON_LOCAL_LOG_REDIS_PORT")
	if path == "" || port == "" {
		t.Skip("isolated loopback integration fixture not requested")
	}
	input, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var batch struct {
		Node   string
		Action string
		Data   json.RawMessage
	}
	if err := json.Unmarshal(input, &batch); err != nil {
		t.Fatal(err)
	}
	node := os.Getenv("TENON_LOCAL_LOG_FIXTURE_NODE")
	if node == "" {
		node = "ffabf327-8940-478f-aa17-e3d3d59212f9"
	}
	if !regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").MatchString(node) || batch.Node != node || batch.Action != "plugin:training-runner-venv:output_batch" {
		t.Fatal("unexpected test scope")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db := 11
	if os.Getenv("TENON_LOCAL_LOG_FIXTURE_DB") == "12" && os.Getenv("TENON_LOCAL_LOG_FIXTURE_NODE") != "" {
		db = 12
	}
	client := redis.NewClient(&redis.Options{Addr: net.JoinHostPort("127.0.0.1", port), DB: db})
	defer client.Close()
	if n, err := client.DBSize(ctx).Result(); err != nil || (db == 11 && n != 0) {
		t.Fatalf("db11 must be empty and isolated: %d %v", n, err)
	}
	initial, err := client.XLen(ctx, events.StreamBusinessLogs).Result()
	if err != nil || initial != 0 {
		t.Fatalf("expected an empty isolated business log stream")
	}
	ordinary, err := client.XLen(ctx, events.StreamGatewayEvents).Result()
	if err != nil {
		t.Fatal(err)
	}
	bundle := makeTunnelPKI(t)
	verifier := pki.NewVerifier(pki.Options{Redis: client})
	if err := verifier.SetCAPEM(bundle.caPEM); err != nil {
		t.Fatal(err)
	}
	verifier.SetServerCertificate(bundle.serverCrt)
	manager := NewManager(Options{GatewayID: "local-business-log-test", Redis: client, Events: events.NewPublisher(client, "local-business-log-test"), Verifier: verifier})
	srv := NewGRPCServer(4 * 1024 * 1024)
	gatewayv1.RegisterNodeAsyncEventServiceServer(srv, manager)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = manager.ServeListener(ctx, ln, srv) }()
	defer srv.Stop()
	secure := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: bundle.caPool, ServerName: "localhost", Certificates: []tls.Certificate{bundle.issueNodeCert(t, 34, batch.Node)}}
	cc, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(secure)))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ack, err := gatewayv1.NewNodeAsyncEventServiceClient(cc).ReportEvent(ctx, &gatewayv1.AsyncNodeEvent{
		NodeUuid: batch.Node, EventId: "loopback-batch", Event: &gatewayv1.AsyncNodeEvent_PluginNodeAction{
			PluginNodeAction: &gatewayv1.PluginNodeActionEvent{Action: batch.Action, PayloadJson: string(batch.Data)}}})
	if err != nil || ack == nil || !ack.Ok {
		t.Fatalf("batch did not reach Redis: %v %v", ack, err)
	}
	if n, err := client.XLen(ctx, events.StreamBusinessLogs).Result(); err != nil || n != 1 {
		t.Fatalf("dedicated stream contains %d: %v", n, err)
	}
	if n, err := client.XLen(ctx, events.StreamGatewayEvents).Result(); err != nil || n != ordinary {
		t.Fatalf("unexpected generic stream entries %d: %v", n, err)
	}
}

// TestBusinessLogLocalPKI provisions the isolated panel acceptance fixture.
// No CA private key is exported. Never reuse these ephemeral certificates.
func TestBusinessLogLocalPKI(t *testing.T) {
	dir := os.Getenv("TENON_LOCAL_LOG_FIXTURE_CERT_DIR")
	node := os.Getenv("TENON_LOCAL_LOG_FIXTURE_NODE")
	if dir == "" || node == "" {
		t.Skip("isolated local panel fixture not requested")
	}
	stat, err := os.Lstat(dir)
	if err != nil || !stat.IsDir() || stat.Mode().Perm() != 0700 || !filepath.IsAbs(dir) {
		t.Fatal("private fixture directory required")
	}
	if !regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").MatchString(node) {
		t.Fatal("fixture node UUID required")
	}
	bundle := makeTunnelPKI(t, "host.docker.internal")
	certs := map[string][]byte{"ca.pem": bundle.caPEM}
	for label, cert := range map[string]tls.Certificate{"server": bundle.serverCrt, "client": bundle.issueNodeCert(t, 34, node)} {
		der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		certs[label+".pem"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
		certs[label+"-key.pem"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	for name, value := range certs {
		fp, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = fp.Write(value)
		cerr := fp.Close()
		if err != nil || cerr != nil {
			t.Fatal("fixture key provisioning failed")
		}
	}
}
