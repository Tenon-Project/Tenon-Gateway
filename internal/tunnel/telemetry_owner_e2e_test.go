package tunnel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"tenon/gateway/internal/events"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"tenon/gateway/internal/pki"
	"tenon/gateway/internal/telemetry"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
)

// Actual mTLS connections to separate gateways share a route directory. The old
// client-streaming RPC remains open after the new gateway takes ownership.
func TestTelemetryMTLSCrossGatewayReconnection(t *testing.T) {
	var rdb *redis.Client
	if addr := os.Getenv("TENON_TEST_REDIS_ADDR"); addr != "" {
		rdb = redis.NewClient(&redis.Options{Addr: addr})
	} else {
		mr := miniredis.RunT(t)
		rdb = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	}
	defer rdb.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bundle := makeTunnelPKI(t)
	node := "11111111-1111-1111-1111-111111111111"
	spoof := "22222222-2222-2222-2222-222222222222"
	cert := bundle.issueNodeCert(t, 17, node)
	start := func(id string) (*Manager, string) {
		t.Helper()
		verifier := pki.NewVerifier(pki.Options{Redis: rdb})
		if err := verifier.SetCAPEM(bundle.caPEM); err != nil {
			t.Fatal(err)
		}
		verifier.SetServerCertificate(bundle.serverCrt)
		mgr := NewManager(Options{GatewayID: id, Redis: rdb, Verifier: verifier, RouteTTL: 90 * time.Second, Events: events.NewPublisher(rdb, id)})
		ingestor := telemetry.NewIngestor(telemetry.Options{GatewayID: id, Redis: rdb, ResolveOwner: mgr.ResolveTelemetryOwner})
		srv := NewGRPCServer(4 * 1024 * 1024)
		gatewayv1.RegisterNodeLifecycleServiceServer(srv, mgr)
		gatewayv1.RegisterNodeTelemetryServiceServer(srv, ingestor)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { srv.Stop(); _ = ln.Close() })
		go func() { _ = mgr.ServeListener(ctx, ln, srv) }()
		return mgr, ln.Addr().String()
	}
	_, addrA := start("gw-telemetry-a")
	_, addrB := start("gw-telemetry-b")
	dial := func(addr string) *grpc.ClientConn {
		t.Helper()
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: bundle.caPool, Certificates: []tls.Certificate{cert}, ServerName: "localhost"}
		cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return cc
	}
	oldCC, newCC := dial(addrA), dial(addrB)
	batch := func(seq uint64, cpu float64) *gatewayv1.TelemetryBatch {
		return &gatewayv1.TelemetryBatch{NodeUuid: spoof, BatchSeq: seq, SentAtMs: 1700000000000 + int64(seq), NodeUsages: []*gatewayv1.NodeUsageSample{{CpuUsage: cpu}}}
	}
	openStream := func(cc *grpc.ClientConn) gatewayv1.NodeTelemetryService_PushTelemetryClient {
		t.Helper()
		stream, err := gatewayv1.NewNodeTelemetryServiceClient(cc).PushTelemetry(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return stream
	}
	// An authenticated certificate without an active handshake cannot publish.
	reportInventory := func(cc *grpc.ClientConn, name string) error {
		ack, err := gatewayv1.NewNodeLifecycleServiceClient(cc).ReportInventory(ctx, &gatewayv1.ReportInventoryRequest{NodeUuid: spoof, RefreshInfo: &gatewayv1.NodeRefreshInfo{Hostname: name}})
		if err == nil && (ack == nil || !ack.Ok) {
			t.Fatalf("missing successful inventory ACK: %v", ack)
		}
		return err
	}
	if err := reportInventory(oldCC, "unbound"); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("unbound inventory accepted: %v", err)
	}
	unbound := openStream(oldCC)
	_ = unbound.Send(batch(1, 99))
	if ack, err := unbound.CloseAndRecv(); status.Code(err) != codes.FailedPrecondition || ack != nil {
		t.Fatalf("pre-handshake telemetry accepted: %v %v", ack, err)
	}
	if got := rdb.Exists(ctx, telemetry.RedisKeyNodeUsagePrefix+node).Val(); got != 0 {
		t.Fatal("unbound stream published snapshot")
	}
	handshake := func(cc *grpc.ClientConn) {
		t.Helper()
		res, err := gatewayv1.NewNodeLifecycleServiceClient(cc).Handshake(ctx, &gatewayv1.HandshakeRequest{NodeUuid: spoof, NodeName: "node-real"})
		if err != nil || !res.Ok {
			t.Fatalf("handshake: %v %v", res, err)
		}
	}
	awaitSnapshot := func(gw, cpu string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			raw := rdb.Get(ctx, telemetry.RedisKeyNodeUsagePrefix+node).Val()
			proof := rdb.Get(ctx, telemetry.RedisKeyNodeUsageGenerationPrefix+node).Val()
			if strings.Contains(raw, `"cpu_usage":`+cpu) && strings.Contains(proof, `"gateway_id":"`+gw+`"`) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("expected current snapshot %s/%s, got %s proof %s", gw, cpu, rdb.Get(ctx, telemetry.RedisKeyNodeUsagePrefix+node).Val(), rdb.Get(ctx, telemetry.RedisKeyNodeUsageGenerationPrefix+node).Val())
	}
	handshake(oldCC)
	oldToken := rdb.HGet(ctx, RedisKeyRoutePrefix+node, "owner_token").Val()
	if err := reportInventory(oldCC, "old-owner"); err != nil {
		t.Fatalf("old inventory rejected before takeover: %v", err)
	}
	old := openStream(oldCC)
	if err := old.Send(batch(2, 12)); err != nil {
		t.Fatal(err)
	}
	awaitSnapshot("gw-telemetry-a", "12")
	previous := rdb.HGet(ctx, RedisKeyRoutePrefix+node, "conn_epoch").Val()
	handshake(newCC)
	newer := rdb.HGet(ctx, RedisKeyRoutePrefix+node, "conn_epoch").Val()
	if previous == "" || newer == "" || previous == newer {
		t.Fatalf("owner epoch did not change: %s %s", previous, newer)
	}
	if err := reportInventory(newCC, "new-owner"); err != nil {
		t.Fatalf("new inventory rejected: %v", err)
	}
	if err := reportInventory(oldCC, "stale-owner"); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("superseded inventory published: %v", err)
	}
	var inventoryEntries []redis.XMessage
	entries, err := rdb.XRange(ctx, events.StreamGatewayEvents, "-", "+").Result()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Values["event_type"] == "node.inventory_reported" {
			inventoryEntries = append(inventoryEntries, entry)
		}
	}
	if len(inventoryEntries) != 2 || inventoryEntries[0].ID == inventoryEntries[1].ID {
		t.Fatalf("incorrect inventory XADD IDs: %v", inventoryEntries)
	}
	for i, entry := range inventoryEntries {
		gateway, epoch, token, hostname := "gw-telemetry-a", previous, oldToken, "old-owner"
		if i == 1 {
			gateway, epoch, token, hostname = "gw-telemetry-b", newer, rdb.HGet(ctx, RedisKeyRoutePrefix+node, "owner_token").Val(), "new-owner"
		}
		raw := entry.Values["payload"].(string)
		var proof map[string]any
		if err := json.Unmarshal([]byte(raw), &proof); err != nil || entry.Values["node_uuid"] != node || entry.Values["gateway_id"] != gateway || proof["gateway_id"] != gateway || proof["conn_epoch"] != epoch || proof["owner_token_sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(token))) || strings.Contains(raw, token) || !strings.Contains(raw, hostname) {
			t.Fatalf("invalid inventory proof: %v err=%v", entry, err)
		}
	}
	fresh := openStream(newCC)
	if err := fresh.Send(batch(3, 34)); err != nil {
		t.Fatal(err)
	}
	awaitSnapshot("gw-telemetry-b", "34")
	// The stale stream remains usable at the transport level, but the next
	// batch must now fail server-side ownership CAS without a success ACK.
	_ = old.Send(batch(4, 98))
	if ack, err := old.CloseAndRecv(); status.Code(err) != codes.FailedPrecondition || ack != nil {
		t.Fatalf("superseded stream accepted: %v %v", ack, err)
	}
	awaitSnapshot("gw-telemetry-b", "34")
	if ack, err := fresh.CloseAndRecv(); err != nil || !ack.Ok || ack.LastAcceptedSeq != 3 || ack.AcceptedSamples != 1 {
		t.Fatalf("new owner ACK: %v %v", ack, err)
	}
	if hb, err := gatewayv1.NewNodeLifecycleServiceClient(newCC).Heartbeat(ctx, &gatewayv1.HeartbeatRequest{NodeUuid: node}); err != nil || !hb.Ok {
		t.Fatalf("new heartbeat affected: %v %v", hb, err)
	}
	if got := rdb.Exists(ctx, telemetry.RedisKeyNodeUsagePrefix+spoof).Val(); got != 0 {
		t.Fatal("spoofed payload UUID controls destination")
	}
	raw := rdb.Get(ctx, telemetry.RedisKeyNodeUsagePrefix+node).Val()
	proof := rdb.Get(ctx, telemetry.RedisKeyNodeUsageGenerationPrefix+node).Val()
	var generation map[string]string
	if err := json.Unmarshal([]byte(proof), &generation); err != nil || generation["conn_epoch"] != newer {
		t.Fatalf("wrong generation proof: %s %v", proof, err)
	}
	token := rdb.HGet(ctx, RedisKeyRoutePrefix+node, "owner_token").Val()
	if token == "" || strings.Contains(raw, token) || strings.Contains(proof, token) {
		t.Fatal("owner token leaked")
	}
	if err := rdb.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reportInventory(newCC, "directory-unavailable"); status.Code(err) != codes.Unavailable {
		t.Fatalf("inventory write acknowledged during Redis outage: %v", err)
	}
}
