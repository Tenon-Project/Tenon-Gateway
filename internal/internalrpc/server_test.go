package internalrpc

import (
	"context"
	"net"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"tenon/gateway/internal/proxy"
	"tenon/gateway/internal/tunnel"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

type stubTelemetryStats struct{ batches uint64 }

func (s stubTelemetryStats) TotalBatches() uint64 { return s.batches }

func TestWithUnaryRecoveryConvertsPanicToInternal(t *testing.T) {
	interceptor := withUnaryRecovery(func(
		ctx context.Context,
		req any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		return handler(ctx, req)
	})
	_, err := interceptor(
		context.Background(),
		nil,
		&grpc.UnaryServerInfo{FullMethod: "/tenon.test/Panic"},
		func(context.Context, any) (any, error) { panic("boom") },
	)
	if status.Code(err) != codes.Internal {
		t.Fatalf("expected Internal after panic, got %v", err)
	}
}

type stubNodeFileSrv struct {
	nodev1.UnimplementedFileServiceServer
}

func (s *stubNodeFileSrv) List(_ context.Context, req *nodev1.FileListRequest) (*nodev1.FileListResponse, error) {
	return &nodev1.FileListResponse{Ok: true, Path: req.Path}, nil
}

type stubLookup struct {
	mu   sync.RWMutex
	conn *grpc.ClientConn
	uuid string
}

func (l *stubLookup) GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if nodeUUID == l.uuid && l.conn != nil {
		return &tunnel.NodeSession{NodeUUID: nodeUUID}, l.conn, true
	}
	return nil, nil, false
}

func TestGatewayInternalServiceAuthAndRPCs(t *testing.T) {
	nodeUUID := "11111111-1111-1111-1111-111111111111"

	nodeLis := bufconn.Listen(1024 * 1024)
	nodeSrv := grpc.NewServer()
	nodev1.RegisterFileServiceServer(nodeSrv, &stubNodeFileSrv{})
	go func() { _ = nodeSrv.Serve(nodeLis) }()
	defer nodeSrv.Stop()

	nodeCC, err := grpc.NewClient("passthrough:///node",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return nodeLis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeCC.Close()

	mgr := tunnel.NewManager(tunnel.Options{GatewayID: "gw-1"})
	eng := proxy.NewEngine(&stubLookup{conn: nodeCC, uuid: nodeUUID}, 8)

	srv := NewServer("super-secret", mgr, eng, stubTelemetryStats{batches: 42})
	grpcSrv := srv.NewGRPCServer(4 * 1024 * 1024)

	intLis := bufconn.Listen(1024 * 1024)
	go func() { _ = grpcSrv.Serve(intLis) }()
	defer grpcSrv.Stop()

	cc, err := grpc.NewClient("passthrough:///internal",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return intLis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()

	client := internalv1.NewGatewayInternalServiceClient(cc)
	ctx := context.Background()

	// Missing secret -> Unauthenticated
	if _, err := client.GetGatewayStats(ctx, &internalv1.GetGatewayStatsRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated without secret, got %v", err)
	}

	// Wrong secret -> PermissionDenied
	badCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderGatewaySecret, "wrong"))
	if _, err := client.GetGatewayStats(badCtx, &internalv1.GetGatewayStatsRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied with wrong secret, got %v", err)
	}

	// Stream without secret -> Unauthenticated
	st, err := client.InvokeNodeServerStream(ctx, &internalv1.InvokeNodeServerStreamRequest{
		NodeUuid:   nodeUUID,
		FullMethod: "/tenon.node.v1.CommandExecutionService/ExecShellSingle",
	})
	if err == nil {
		_, err = st.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated on stream without secret, got %v", err)
	}

	// Authorized calls
	authCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderGatewaySecret, "super-secret"))
	statsResp, err := client.GetGatewayStats(authCtx, &internalv1.GetGatewayStatsRequest{})
	if err != nil {
		t.Fatalf("GetGatewayStats failed: %v", err)
	}
	if statsResp.TotalTelemetryBatches != 42 {
		t.Fatalf("expected 42 telemetry batches, got %d", statsResp.TotalTelemetryBatches)
	}

	rawReq, _ := proto.Marshal(&nodev1.FileListRequest{Path: "/opt"})
	unaryResp, err := client.InvokeNodeUnary(authCtx, &internalv1.InvokeNodeUnaryRequest{
		NodeUuid:        nodeUUID,
		FullMethod:      "/tenon.node.v1.FileService/List",
		RequestProtobuf: rawReq,
	})
	if err != nil || !unaryResp.Ok {
		t.Fatalf("InvokeNodeUnary failed: %+v err=%v", unaryResp, err)
	}

	ack, err := client.DisconnectNode(authCtx, &internalv1.DisconnectNodeRequest{
		NodeUuid: nodeUUID,
		Reason:   "maintenance",
	})
	if err != nil || !ack.Ok {
		t.Fatalf("DisconnectNode failed: %+v err=%v", ack, err)
	}
}
