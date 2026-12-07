package internalrpc

import (
	"context"
	"crypto/subtle"
	"log"
	"runtime/debug"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"tenon/gateway/internal/proxy"
	"tenon/gateway/internal/tunnel"
	commonv1 "tenon/gateway/pkg/tenonproto/tenon/common/v1"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
)

const HeaderGatewaySecret = "x-tenon-gateway-secret"

// TelemetryStatsProvider reports cumulative accepted telemetry batches.
type TelemetryStatsProvider interface {
	TotalBatches() uint64
}

// Server implements GatewayInternalService for the Django control plane.
type Server struct {
	internalv1.UnimplementedGatewayInternalServiceServer

	secret    string
	tunnels   *tunnel.Manager
	proxyEng  *proxy.Engine
	telemetry TelemetryStatsProvider
	startedAt time.Time
}

// NewServer creates a new GatewayInternalService server.
func NewServer(secret string, tunnels *tunnel.Manager, proxyEng *proxy.Engine, telemetry TelemetryStatsProvider) *Server {
	return &Server{
		secret:    secret,
		tunnels:   tunnels,
		proxyEng:  proxyEng,
		telemetry: telemetry,
		startedAt: time.Now(),
	}
}

// NewGRPCServer constructs a gRPC server enforcing x-tenon-gateway-secret on all unary and stream RPCs.
func (s *Server) NewGRPCServer(maxRecvMsgSize int) *grpc.Server {
	if maxRecvMsgSize <= 0 {
		maxRecvMsgSize = 32 * 1024 * 1024
	}
	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(maxRecvMsgSize),
		grpc.MaxSendMsgSize(maxRecvMsgSize),
		grpc.UnaryInterceptor(withUnaryRecovery(s.unaryAuthInterceptor)),
		grpc.StreamInterceptor(withStreamRecovery(s.streamAuthInterceptor)),
	)
	internalv1.RegisterGatewayInternalServiceServer(srv, s)
	return srv
}

// withUnaryRecovery 防止单次 RPC 的 panic 终止整个网关进程。
func withUnaryRecovery(next grpc.UnaryServerInterceptor) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("gateway internal unary panic method=%s panic=%v\n%s", info.FullMethod, recovered, debug.Stack())
				resp = nil
				err = status.Error(codes.Internal, "gateway internal error")
			}
		}()
		return next(ctx, req, info, handler)
	}
}

// withStreamRecovery 防止流式 RPC 的 panic 终止整个网关进程。
func withStreamRecovery(next grpc.StreamServerInterceptor) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("gateway internal stream panic method=%s panic=%v\n%s", info.FullMethod, recovered, debug.Stack())
				err = status.Error(codes.Internal, "gateway internal error")
			}
		}()
		return next(srv, stream, info, handler)
	}
}

func (s *Server) authorize(ctx context.Context) error {
	if s.secret == "" {
		return status.Error(codes.PermissionDenied, "gateway internal secret not configured")
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get(HeaderGatewaySecret)
	if len(vals) == 0 {
		return status.Error(codes.Unauthenticated, "missing x-tenon-gateway-secret")
	}
	provided := vals[0]
	if subtle.ConstantTimeCompare([]byte(provided), []byte(s.secret)) != 1 {
		return status.Error(codes.PermissionDenied, "invalid x-tenon-gateway-secret")
	}
	return nil
}

func (s *Server) unaryAuthInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if err := s.authorize(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (s *Server) streamAuthInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := s.authorize(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

// InvokeNodeUnary dispatches a raw protobuf unary call to the target node.
func (s *Server) InvokeNodeUnary(ctx context.Context, req *internalv1.InvokeNodeUnaryRequest) (*internalv1.InvokeNodeUnaryResponse, error) {
	return s.proxyEng.InvokeUnary(ctx, req)
}

// InvokeNodeServerStream dispatches a raw protobuf server-streaming call to the target node.
func (s *Server) InvokeNodeServerStream(req *internalv1.InvokeNodeServerStreamRequest, stream grpc.ServerStreamingServer[internalv1.InvokeNodeStreamChunk]) error {
	return s.proxyEng.InvokeServerStream(req, stream)
}

// DisconnectNode closes the target node's active tunnels and cleans up its route.
func (s *Server) DisconnectNode(ctx context.Context, req *internalv1.DisconnectNodeRequest) (*commonv1.Ack, error) {
	if req == nil || strings.TrimSpace(req.NodeUuid) == "" {
		return nil, status.Error(codes.InvalidArgument, "node_uuid is required")
	}
	if err := s.tunnels.DisconnectNode(ctx, req.NodeUuid, req.Reason); err != nil {
		return nil, status.Errorf(codes.Internal, "disconnect node: %v", err)
	}
	return &commonv1.Ack{
		Ok:      true,
		Code:    "OK",
		Message: "disconnected",
	}, nil
}

// GetGatewayStats returns live gateway tunnel and throughput statistics.
func (s *Server) GetGatewayStats(_ context.Context, req *internalv1.GetGatewayStatsRequest) (*internalv1.GetGatewayStatsResponse, error) {
	var filter []string
	if req != nil {
		filter = req.NodeUuids
	}
	nodes := s.tunnels.Stats(filter)
	var totalBatches uint64
	if s.telemetry != nil {
		totalBatches = s.telemetry.TotalBatches()
	}
	var totalReverse uint64
	if s.proxyEng != nil {
		totalReverse = s.proxyEng.TotalReverseRPCs()
	}
	return &internalv1.GetGatewayStatsResponse{
		ConnectedNodes:        s.tunnels.ConnectedCount(),
		TotalReverseRpcs:      totalReverse,
		TotalTelemetryBatches: totalBatches,
		UptimeSeconds:         int64(time.Since(s.startedAt).Seconds()),
		Nodes:                 nodes,
	}, nil
}
