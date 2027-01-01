package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"tenon/gateway/internal/tunnel"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

func TestPluginInvokeTimeout(t *testing.T) {
	const invoke = "/tenon.node.v1.PluginService/Invoke"
	if resolveRPCTimeout(invoke, 2500000, 30000) != 2500*time.Second ||
		resolveRPCTimeout(invoke, 0, 30000) != 30*time.Second ||
		resolveRPCTimeout(invoke, 4000000, 30000) != time.Hour ||
		resolveRPCTimeout("/other", 2500000, 30000) != 10*time.Minute {
		t.Fatal("unexpected node RPC deadline")
	}
}

func TestRawBytesCodecNameMatchesGrpclibProto(t *testing.T) {
	// grpclib validates application/grpc+<subtype> against ProtoCodec's "proto".
	if got := (RawBytesCodec{}).Name(); got != "proto" {
		t.Fatalf("RawBytesCodec.Name() = %q, want proto", got)
	}
}

type fakeSessionLookup struct {
	mu       sync.RWMutex
	sessions map[string]*tunnel.NodeSession
	conns    map[string]*grpc.ClientConn
}

func (f *fakeSessionLookup) GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	cc, ok := f.conns[nodeUUID]
	return f.sessions[nodeUUID], cc, ok && cc != nil
}

type mockNodeFileServer struct {
	nodev1.UnimplementedFileServiceServer
	lastMD  metadata.MD
	holdCh  chan struct{}
	streamN int
}

func (m *mockNodeFileServer) List(ctx context.Context, req *nodev1.FileListRequest) (*nodev1.FileListResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	m.lastMD = md
	if m.holdCh != nil {
		select {
		case <-m.holdCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if req.Path == "/not-found" {
		return nil, status.Error(codes.NotFound, "missing dir")
	}
	return &nodev1.FileListResponse{
		Ok:   true,
		Path: req.Path,
	}, nil
}

type mockCommandServer struct {
	nodev1.UnimplementedCommandExecutionServiceServer
	chunks [][]byte
}

func (m *mockCommandServer) ExecShellSingle(_ *nodev1.ExecShellSingleRequest, stream grpc.ServerStreamingServer[nodev1.ExecShellSingleFrame]) error {
	for i, c := range m.chunks {
		if err := stream.Send(&nodev1.ExecShellSingleFrame{
			EventKind: "output",
			Seq:       uint64(i + 1),
			Payload:   c,
		}); err != nil {
			return err
		}
	}
	return nil
}

func setupReverseBufConn(t *testing.T, fileSrv *mockNodeFileServer, cmdSrv *mockCommandServer) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	if fileSrv != nil {
		nodev1.RegisterFileServiceServer(srv, fileSrv)
	}
	if cmdSrv != nil {
		nodev1.RegisterCommandExecutionServiceServer(srv, cmdSrv)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func TestRawBytesCodecAndInvokeUnary(t *testing.T) {
	nodeUUID := "11111111-1111-1111-1111-111111111111"
	fileSrv := &mockNodeFileServer{}
	cc := setupReverseBufConn(t, fileSrv, nil)

	sess := &tunnel.NodeSession{NodeUUID: nodeUUID}
	eng := NewEngine(&fakeSessionLookup{
		sessions: map[string]*tunnel.NodeSession{nodeUUID: sess},
		conns:    map[string]*grpc.ClientConn{nodeUUID: cc},
	}, 4)

	rawReq, err := proto.Marshal(&nodev1.FileListRequest{Path: "/var/log"})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := eng.InvokeUnary(context.Background(), &internalv1.InvokeNodeUnaryRequest{
		NodeUuid:        nodeUUID,
		FullMethod:      "/tenon.node.v1.FileService/List",
		RequestProtobuf: rawReq,
		ActorUserId:     "42",
		TraceId:         "trace-123",
		ForwardMetadata: map[string]string{
			"x-tenon-sign-ts":    "1700000000",
			"x-tenon-sign-nonce": "nonce-1",
			"x-tenon-sign-hmac":  "hmac-sig",
		},
	})
	if err != nil {
		t.Fatalf("InvokeUnary failed: %v", err)
	}
	if !resp.Ok || resp.GrpcCode != int32(codes.OK) {
		t.Fatalf("expected ok unary response, got: %+v", resp)
	}

	var decoded nodev1.FileListResponse
	if err := proto.Unmarshal(resp.ResponseProtobuf, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.GetOk() || decoded.GetPath() != "/var/log" {
		t.Fatalf("unexpected decoded response: %+v", &decoded)
	}

	if vals := fileSrv.lastMD.Get("x-tenon-sign-hmac"); len(vals) != 1 || vals[0] != "hmac-sig" {
		t.Fatalf("expected x-tenon-sign-hmac forwarded, got %v", fileSrv.lastMD)
	}
	if vals := fileSrv.lastMD.Get("x-tenon-actor-user-id"); len(vals) != 1 || vals[0] != "42" {
		t.Fatalf("expected x-tenon-actor-user-id forwarded, got %v", fileSrv.lastMD)
	}

	// Node-side non-transport error returns Ok=false with GrpcCode=NotFound
	notFoundReq, _ := proto.Marshal(&nodev1.FileListRequest{Path: "/not-found"})
	nfResp, err := eng.InvokeUnary(context.Background(), &internalv1.InvokeNodeUnaryRequest{
		NodeUuid:        nodeUUID,
		FullMethod:      "/tenon.node.v1.FileService/List",
		RequestProtobuf: notFoundReq,
	})
	if err != nil {
		t.Fatalf("expected node NotFound encapsulated in response, got error: %v", err)
	}
	if nfResp.Ok || nfResp.GrpcCode != int32(codes.NotFound) {
		t.Fatalf("expected Ok=false NotFound, got %+v", nfResp)
	}

	// Disconnected node returns codes.Unavailable
	_, err = eng.InvokeUnary(context.Background(), &internalv1.InvokeNodeUnaryRequest{
		NodeUuid:        "22222222-2222-2222-2222-222222222222",
		FullMethod:      "/tenon.node.v1.FileService/List",
		RequestProtobuf: rawReq,
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("expected Unavailable for disconnected node, got %v", err)
	}

	// Disallowed method returns PermissionDenied
	_, err = eng.InvokeUnary(context.Background(), &internalv1.InvokeNodeUnaryRequest{
		NodeUuid:        nodeUUID,
		FullMethod:      "/tenon.internal.v1.GatewayInternalService/GetGatewayStats",
		RequestProtobuf: rawReq,
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for non-node method, got %v", err)
	}

	_, err = eng.InvokeUnary(context.Background(), &internalv1.InvokeNodeUnaryRequest{
		NodeUuid:        nodeUUID,
		FullMethod:      "/tenon.node.v1.FutureService/NewMethod",
		RequestProtobuf: rawReq,
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unregistered future RPC should be rejected by the gateway, got %v", err)
	}
}

func TestBackpressureLimit(t *testing.T) {
	nodeUUID := "11111111-1111-1111-1111-111111111111"
	holdCh := make(chan struct{})
	fileSrv := &mockNodeFileServer{holdCh: holdCh}
	cc := setupReverseBufConn(t, fileSrv, nil)

	eng := NewEngine(&fakeSessionLookup{
		sessions: map[string]*tunnel.NodeSession{nodeUUID: {NodeUUID: nodeUUID}},
		conns:    map[string]*grpc.ClientConn{nodeUUID: cc},
	}, 1)

	rawReq, _ := proto.Marshal(&nodev1.FileListRequest{Path: "/hold"})
	firstDone := make(chan error, 1)
	go func() {
		_, err := eng.InvokeUnary(context.Background(), &internalv1.InvokeNodeUnaryRequest{
			NodeUuid:        nodeUUID,
			FullMethod:      "/tenon.node.v1.FileService/List",
			RequestProtobuf: rawReq,
		})
		firstDone <- err
	}()

	time.Sleep(50 * time.Millisecond)
	_, err := eng.InvokeUnary(context.Background(), &internalv1.InvokeNodeUnaryRequest{
		NodeUuid:        nodeUUID,
		FullMethod:      "/tenon.node.v1.FileService/List",
		RequestProtobuf: rawReq,
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted when slot full, got %v", err)
	}

	close(holdCh)
	if err := <-firstDone; err != nil {
		t.Fatalf("first call failed: %v", err)
	}
}

type mockStreamServer struct {
	grpc.ServerStream
	ctx    context.Context
	chunks []*internalv1.InvokeNodeStreamChunk
}

func (m *mockStreamServer) Context() context.Context { return m.ctx }
func (m *mockStreamServer) Send(chunk *internalv1.InvokeNodeStreamChunk) error {
	m.chunks = append(m.chunks, chunk)
	return nil
}

func TestInvokeServerStream(t *testing.T) {
	nodeUUID := "11111111-1111-1111-1111-111111111111"
	cmdSrv := &mockCommandServer{chunks: [][]byte{[]byte("line1\n"), []byte("line2\n")}}
	cc := setupReverseBufConn(t, nil, cmdSrv)

	eng := NewEngine(&fakeSessionLookup{
		sessions: map[string]*tunnel.NodeSession{nodeUUID: {NodeUUID: nodeUUID}},
		conns:    map[string]*grpc.ClientConn{nodeUUID: cc},
	}, 4)

	rawReq, _ := proto.Marshal(&nodev1.ExecShellSingleRequest{Shell: "echo hi"})
	ss := &mockStreamServer{ctx: context.Background()}
	if err := eng.InvokeServerStream(&internalv1.InvokeNodeServerStreamRequest{
		NodeUuid:        nodeUUID,
		FullMethod:      "/tenon.node.v1.CommandExecutionService/ExecShellSingle",
		RequestProtobuf: rawReq,
	}, ss); err != nil {
		t.Fatalf("InvokeServerStream failed: %v", err)
	}

	if len(ss.chunks) != 3 {
		t.Fatalf("expected 2 data chunks + 1 EOF chunk, got %d", len(ss.chunks))
	}
	if !ss.chunks[2].Eof || ss.chunks[2].GrpcCode != int32(codes.OK) {
		t.Fatalf("expected final EOF chunk with OK, got %+v", ss.chunks[2])
	}
	var c1 nodev1.ExecShellSingleFrame
	if err := proto.Unmarshal(ss.chunks[0].ResponseProtobuf, &c1); err != nil {
		t.Fatal(err)
	}
	if string(c1.Payload) != "line1\n" {
		t.Fatalf("unexpected chunk 1 payload: %q", string(c1.Payload))
	}
	_ = errors.Is(io.EOF, io.EOF)
}

func TestOutputBatchGuardUsesSelectedSessionAndNeverSendsOldNode(t *testing.T) {
	server := &mockNodeFileServer{}
	cc := setupReverseBufConn(t, server, nil)
	lookup := &fakeSessionLookup{
		sessions: map[string]*tunnel.NodeSession{"node-1": {ProtocolVersion: 31}},
		conns:    map[string]*grpc.ClientConn{"node-1": cc},
	}
	eng := NewEngine(lookup, 16)
	req := &internalv1.InvokeNodeUnaryRequest{
		NodeUuid: "node-1", FullMethod: "/tenon.node.v1.PluginService/Invoke",
		ForwardMetadata: map[string]string{OutputBatchGuardHeader: "31"},
	}
	// The preceding stats may have observed 31, but the route has since changed.
	lookup.mu.Lock()
	lookup.sessions["node-1"] = &tunnel.NodeSession{ProtocolVersion: 30}
	lookup.mu.Unlock()
	if _, err := eng.InvokeUnary(context.Background(), req); status.Code(err) != codes.FailedPrecondition ||
		status.Convert(err).Message() != OutputBatchGuardMismatch || eng.TotalReverseRPCs() != 0 {
		t.Fatalf("old node was not rejected before any send: %v", err)
	}
	lookup.mu.Lock()
	lookup.sessions["node-1"] = &tunnel.NodeSession{ProtocolVersion: 31}
	lookup.mu.Unlock()
	req.ForwardMetadata[OutputBatchGuardHeader] = "32"
	if _, err := eng.InvokeUnary(context.Background(), req); status.Code(err) != codes.FailedPrecondition || eng.TotalReverseRPCs() != 0 {
		t.Fatalf("Node31 must not receive a Node32 gap negotiation: %v", err)
	}
	lookup.mu.Lock()
	lookup.sessions["node-1"] = &tunnel.NodeSession{ProtocolVersion: 32, ConnEpoch: "new-epoch"}
	lookup.mu.Unlock()
	req.ForwardMetadata[OutputBatchGuardHeader] = "32:old-epoch"
	if _, err := eng.InvokeUnary(context.Background(), req); status.Code(err) != codes.FailedPrecondition || eng.TotalReverseRPCs() != 0 {
		t.Fatalf("wrong epoch must not be sent: %v", err)
	}
	req.ForwardMetadata[OutputBatchGuardHeader] = "32:new-epoch"
	// Mock node doesn't implement plugin RPC, but the negotiated request is dispatched.
	res, err := eng.InvokeUnary(context.Background(), req)
	if err != nil || res == nil || res.GrpcCode != int32(codes.Unimplemented) || eng.TotalReverseRPCs() != 1 {
		t.Fatalf("new node did not follow normal dispatch: res=%v err=%v", res, err)
	}
	// Legacy gateway would forward the deliberately invalid internal header.
	// gRPC rejects it client-side, before a request reaches the older node.
	wire, _ := proto.Marshal(&nodev1.FileListRequest{Path: "/not-sent"})
	var response []byte
	err = cc.Invoke(metadata.NewOutgoingContext(context.Background(), metadata.Pairs(OutputBatchGuardHeader, "31")),
		"/tenon.node.v1.FileService/List", wire, &response, grpc.ForceCodec(RawBytesCodec{}))
	if err == nil || server.lastMD != nil {
		t.Fatalf("legacy gateway would forward a guarded request: %v", err)
	}
}
