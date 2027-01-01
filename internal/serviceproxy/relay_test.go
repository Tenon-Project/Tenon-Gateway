package serviceproxy

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"tenon/gateway/internal/pki"

	"tenon/gateway/internal/internalrpc"
	"tenon/gateway/internal/tunnel"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

type fakeTunnelDir struct {
	gatewayID string
	mu        sync.RWMutex
	owners    map[string]tunnel.RouteOwner
	local     map[string]struct {
		sess *tunnel.NodeSession
		cc   *grpc.ClientConn
	}
}

func (f *fakeTunnelDir) GatewayID() string { return f.gatewayID }

func (f *fakeTunnelDir) GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	entry, ok := f.local[strings.ToLower(nodeUUID)]
	if !ok || entry.sess == nil || entry.cc == nil {
		return nil, nil, false
	}
	return entry.sess, entry.cc, true
}

func (f *fakeTunnelDir) LookupRouteOwner(_ context.Context, nodeUUID string) (tunnel.RouteOwner, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	o, ok := f.owners[strings.ToLower(nodeUUID)]
	return o, ok, nil
}

type fakeNodeServiceProxy struct {
	nodev1.UnimplementedServiceProxyServer

	openCount     atomic.Int32
	dropAfterOpen atomic.Bool
	lastReqID     atomic.Value
}

func (n *fakeNodeServiceProxy) Open(stream grpc.BidiStreamingServer[nodev1.Frame, nodev1.Frame]) error {
	md, ok := metadata.FromIncomingContext(stream.Context())
	if !ok || len(md.Get("x-tenon-sign-hmac")) == 0 {
		return status.Error(codes.PermissionDenied, "missing critical signature")
	}

	first, err := stream.Recv()
	if err != nil {
		return err
	}
	openMsg := first.GetOpen()
	if openMsg == nil || len(openMsg.GetGrant()) == 0 {
		return status.Error(codes.InvalidArgument, "missing Open or grant")
	}

	n.openCount.Add(1)
	n.lastReqID.Store(openMsg.GetRequestId())

	if n.dropAfterOpen.Load() {
		// Simulate connection drop after Open reached Node (lost Ready / post-submit disconnect)
		return status.Error(codes.Unavailable, "simulated reverse tunnel disconnect after Open")
	}

	if err := stream.Send(&nodev1.Frame{
		Kind: &nodev1.Frame_Ready{
			Ready: &nodev1.Ready{EndpointGeneration: openMsg.GetEndpointGeneration()},
		},
	}); err != nil {
		return err
	}

	var body []byte
	for {
		f, rErr := stream.Recv()
		if rErr != nil {
			return rErr
		}
		if d := f.GetData(); d != nil {
			body = append(body, d.Payload...)
		}
		if f.GetHalfClose() != nil {
			break
		}
	}

	if err := stream.Send(&nodev1.Frame{
		Kind: &nodev1.Frame_ResponseHead{
			ResponseHead: &nodev1.ResponseHead{
				Status: 200,
				Headers: []*nodev1.Header{
					{Name: "Content-Type", Value: []byte("application/json")},
				},
			},
		},
	}); err != nil {
		return err
	}

	reply, _ := json.Marshal(map[string]any{
		"request_id": openMsg.GetRequestId(),
		"body":       string(body),
	})
	if err := stream.Send(&nodev1.Frame{
		Kind: &nodev1.Frame_Data{Data: &nodev1.Data{Payload: reply}},
	}); err != nil {
		return err
	}
	return stream.Send(&nodev1.Frame{
		Kind: &nodev1.Frame_HalfClose{HalfClose: &nodev1.HalfClose{}},
	})
}

func TestOneHopPeerRelayHopLimitStaleOwnerRefreshAndZeroPostOpenReplay(t *testing.T) {
	const (
		nodeUUID       = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
		nodeSignKey    = "node-shared-signing-secret"
		internalSecret = "cluster-gateway-internal-secret"
	)

	// Start fake Node reverse gRPC server (owned by gateway-b)
	nodeImpl := &fakeNodeServiceProxy{}
	nodeGRPC := grpc.NewServer()
	nodev1.RegisterServiceProxyServer(nodeGRPC, nodeImpl)
	nodeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = nodeGRPC.Serve(nodeLn) }()
	defer nodeGRPC.Stop()

	revCC, err := grpc.NewClient(nodeLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer revCC.Close()

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	snapPayload := SnapshotPayload{
		Revision:     50,
		NodeSignKeys: map[string]string{nodeUUID: nodeSignKey},
		Policies: []PolicyEntry{{
			ID:            "pol-node",
			OwnerPluginID: "test_plugin",
			Service:       "preview",
			Version:       1,
			Enabled:       true,
			AllowPublic:   true,
			OutageMode:    OutageModeDeny,
		}},
		Endpoints: []EndpointEntry{{
			ID:             "ep-7",
			PolicyID:       "pol-node",
			OwnerPluginID:  "test_plugin",
			Service:        "preview",
			Transport:      "node",
			NodeUUID:       nodeUUID,
			Generation:     1,
			ReadinessState: "ready",
			ResourceID:     "r42",
		}},
		Routes: []RouteEntry{{
			ID:                 "rt-9",
			PolicyID:           "pol-node",
			PolicyVersion:      1,
			OwnerPluginID:      "test_plugin",
			Service:            "preview",
			HostAscii:          "rt9.apps.example.test",
			EndpointID:         "ep-7",
			EndpointGeneration: 1,
			ResourceID:         "r42",
			PathPrefix:         "/",
			Access:             "public",
			Protocols:          []string{"http", "websocket"},
			Version:            1,
			State:              "active",
			Revision:           50,
		}},
	}

	// Set up gateway-b (holds reverse tunnel to nodeUUID)
	dirB := &fakeTunnelDir{
		gatewayID: "gateway-b",
		owners:    make(map[string]tunnel.RouteOwner),
		local: map[string]struct {
			sess *tunnel.NodeSession
			cc   *grpc.ClientConn
		}{
			nodeUUID: {
				sess: &tunnel.NodeSession{
					NodeUUID:   nodeUUID,
					ConnEpoch:  "epoch-b-1",
					OwnerToken: "tok-b-1",
				},
				cc: revCC,
			},
		},
	}
	streamsB := NewStreamRegistry(StreamLimits{})
	stateB := NewStateStore("gateway-b", "http://panel.internal", internalSecret, streamsB, rdb, nil, 5*time.Second)
	stateB.InstallSnapshot(snapPayload, time.Now().UTC())

	relayB := NewRelayServer(RelayServerOptions{
		GatewayID: "gateway-b",
		Tunnels:   dirB,
		State:     stateB,
		Streams:   streamsB,
	})
	internalSrvB := internalrpc.NewServer(internalSecret, nil, nil, nil)
	internalSrvB.SetRelayServer(relayB)
	serverTLS, clientTLS := testRelayConfigs(t)
	grpcB, err := internalSrvB.NewRelayGRPCServer(4*1024*1024, serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = grpcB.Serve(lnB) }()
	defer grpcB.Stop()

	// Set up gateway-a (entry gateway receiving HTTP traffic, does NOT hold local tunnel to nodeUUID)
	dirA := &fakeTunnelDir{
		gatewayID: "gateway-a",
		owners: map[string]tunnel.RouteOwner{
			nodeUUID: {
				NodeUUID:      nodeUUID,
				GatewayID:     "gateway-b",
				RelayGRPCAddr: lnB.Addr().String(),
				ConnEpoch:     "epoch-b-1",
				OwnerToken:    "tok-b-1",
			},
		},
		local: make(map[string]struct {
			sess *tunnel.NodeSession
			cc   *grpc.ClientConn
		}),
	}
	streamsA := NewStreamRegistry(StreamLimits{})
	stateA := NewStateStore("gateway-a", "http://panel.internal", internalSecret, streamsA, rdb, nil, 5*time.Second)
	stateA.InstallSnapshot(snapPayload, time.Now().UTC())

	nodeProxyA := NewNodeProxy(NodeProxyOptions{
		GatewayID:      "gateway-a",
		InternalSecret: internalSecret,
		Tunnels:        dirA,
		State:          stateA,
		PeerTLSConfig:  clientTLS,
	})
	defer nodeProxyA.Close()

	srvA := NewServer(ServerOptions{
		GatewayID: "gateway-a",
		State:     stateA,
		Auth:      NewAuthManager(AuthOptions{PanelPublicURL: "https://panel.example.test", Redis: rdb}),
		Streams:   streamsA,
		Node:      nodeProxyA,
	})
	httpLnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srvA.ListenAndServe(ctx, httpLnA) }()

	// 1. Happy path: Browser -> Gateway A -> 1-hop Relay -> Gateway B -> Reverse gRPC -> Node
	req1, _ := http.NewRequest(http.MethodPost, "http://"+httpLnA.Addr().String()+"/submit", strings.NewReader("payload-r42"))
	req1.Host = "rt9.apps.example.test"
	req1.Header.Set("Origin", "https://rt9.apps.example.test")
	req1.Header.Set("X-Request-Id", "req-relay-ok-001")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || !strings.Contains(string(body1), "payload-r42") {
		t.Fatalf("expected 200 OK across 1-hop relay, got %d body=%s", resp1.StatusCode, string(body1))
	}
	if nodeImpl.openCount.Load() != 1 {
		t.Fatalf("expected exactly 1 Node Open call, got %d", nodeImpl.openCount.Load())
	}

	// No old plaintext RPC listener may expose the relay, even with the shared secret.
	legacy := internalSrvB.NewGRPCServer(1024)
	legacyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = legacy.Serve(legacyLn) }()
	defer legacy.Stop()
	probe := func(cc *grpc.ClientConn, caller string) error {
		defer cc.Close()
		deadline, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		deadline = metadata.NewOutgoingContext(deadline, metadata.Pairs(internalrpc.HeaderGatewaySecret, internalSecret, pki.RelaySourceGatewayHeader, caller))
		stream, err := internalv1.NewGatewayRelayClient(cc).Forward(deadline)
		if err != nil {
			return err
		}
		_ = stream.Send(&internalv1.RelayFrame{Hop: 1})
		_, err = stream.Recv()
		return err
	}
	plain, err := grpc.NewClient(legacyLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	if err = probe(plain, "gateway-a"); status.Code(err) != codes.Unimplemented {
		t.Fatalf("legacy listener exposed relay: %v", err)
	}
	plain, err = grpc.NewClient(lnB.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	if err = probe(plain, "gateway-a"); err == nil {
		t.Fatal("relay accepted plaintext")
	}
	authTLS, err := pki.RelayClientTLS(clientTLS, "gateway-b")
	if err != nil {
		t.Fatal(err)
	}
	certless := authTLS.Clone()
	certless.Certificates = nil
	cc, err := grpc.NewClient(lnB.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(certless)))
	if err != nil {
		t.Fatal(err)
	}
	if err = probe(cc, "gateway-a"); err == nil {
		t.Fatal("relay accepted client without certificate")
	}
	wrongTLS, err := pki.RelayClientTLS(clientTLS, "gateway-c")
	if err != nil {
		t.Fatal(err)
	}
	cc, err = grpc.NewClient(lnB.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(wrongTLS)))
	if err != nil {
		t.Fatal(err)
	}
	if err = probe(cc, "gateway-a"); err == nil {
		t.Fatal("client accepted wrong peer identity")
	}
	cc, err = grpc.NewClient(lnB.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(authTLS)))
	if err != nil {
		t.Fatal(err)
	}
	if err = probe(cc, "gateway-c"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("relay accepted forged caller identity: %v", err)
	}
	if nodeImpl.openCount.Load() != 1 {
		t.Fatal("unauthorized probe reached node")
	}

	// 2. Enforce hop == 1 strictly: hop=2 on GatewayRelay.Forward MUST be rejected with PermissionDenied!
	peerTLS, err := pki.RelayClientTLS(clientTLS, "gateway-b")
	if err != nil {
		t.Fatal(err)
	}
	peerCC, err := grpc.NewClient(lnB.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(peerTLS)))
	if err != nil {
		t.Fatal(err)
	}
	defer peerCC.Close()
	outCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(internalrpc.HeaderGatewaySecret, internalSecret, pki.RelaySourceGatewayHeader, "gateway-a"))
	hopStream, err := internalv1.NewGatewayRelayClient(peerCC).Forward(outCtx)
	if err != nil {
		t.Fatal(err)
	}
	_ = hopStream.Send(&internalv1.RelayFrame{
		TargetGatewayId: "gateway-b",
		NodeUuid:        nodeUUID,
		Hop:             2,
		Frame:           &nodev1.Frame{Kind: &nodev1.Frame_Open{Open: &nodev1.Open{RequestId: "req-hop-2"}}},
	})
	_, hopErr := hopStream.Recv()
	if status.Code(hopErr) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for hop=2 relay, got %v", hopErr)
	}

	// 3. R09: Disconnect AFTER Open reached Node -> ZERO automatic replay! Node receives Open ONCE, client gets 503 + request_id!
	nodeImpl.openCount.Store(0)
	nodeImpl.dropAfterOpen.Store(true)
	reqDrop, _ := http.NewRequest(http.MethodPost, "http://"+httpLnA.Addr().String()+"/mutate", strings.NewReader("critical-write"))
	reqDrop.Host = "rt9.apps.example.test"
	reqDrop.Header.Set("Origin", "https://rt9.apps.example.test")
	reqDrop.Header.Set("X-Request-Id", "req-no-replay-999")
	respDrop, err := http.DefaultClient.Do(reqDrop)
	if err != nil {
		t.Fatal(err)
	}
	dropBody, _ := io.ReadAll(respDrop.Body)
	_ = respDrop.Body.Close()

	if respDrop.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on post-Open disconnect, got %d body=%s", respDrop.StatusCode, string(dropBody))
	}
	if !strings.Contains(string(dropBody), "req-no-replay-999") {
		t.Fatalf("expected 503 body to include request_id req-no-replay-999, got %s", string(dropBody))
	}
	if nodeImpl.openCount.Load() != 1 {
		t.Fatalf("expected ZERO automatic replay after Open was sent (count=1), got %d", nodeImpl.openCount.Load())
	}

	// 4. Stale owner token on B -> B rejects BEFORE touching Node (count stays 0!) and returns 503 when no fresh owner exists
	nodeImpl.openCount.Store(0)
	nodeImpl.dropAfterOpen.Store(false)
	dirA.mu.Lock()
	dirA.owners[nodeUUID] = tunnel.RouteOwner{
		NodeUUID:      nodeUUID,
		GatewayID:     "gateway-b",
		RelayGRPCAddr: lnB.Addr().String(),
		ConnEpoch:     "stale-epoch-old",
		OwnerToken:    "stale-token-old",
	}
	dirA.mu.Unlock()

	reqStale, _ := http.NewRequest(http.MethodGet, "http://"+httpLnA.Addr().String()+"/check", nil)
	reqStale.Host = "rt9.apps.example.test"
	respStale, err := http.DefaultClient.Do(reqStale)
	if err != nil {
		t.Fatal(err)
	}
	_ = respStale.Body.Close()
	if respStale.StatusCode != http.StatusServiceUnavailable || nodeImpl.openCount.Load() != 0 {
		t.Fatalf("expected 503 and 0 Node calls on stale owner, got status=%d openCount=%d", respStale.StatusCode, nodeImpl.openCount.Load())
	}
}
