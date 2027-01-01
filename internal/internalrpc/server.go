// Package internalrpc 实现面向 Django 控制面的 GatewayInternalService：
// 节点 RPC 反向调用、节点断开、网关统计，以及可选的对等网关 relay 转发。
// 所有 unary/stream RPC 都强制校验 x-tenon-gateway-secret，并以拦截器
// 兜底 panic 恢复，防止单次调用崩溃拖垮整个网关进程。
package internalrpc

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"log"
	"runtime/debug"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"tenon/gateway/internal/proxy"
	"tenon/gateway/internal/tunnel"
	commonv1 "tenon/gateway/pkg/tenonproto/tenon/common/v1"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
)

// HeaderGatewaySecret 是网关内部服务共享密钥的请求头名。
const HeaderGatewaySecret = "x-tenon-gateway-secret"

// TelemetryStatsProvider 报告累计接收的遥测批次数。
type TelemetryStatsProvider interface {
	TotalBatches() uint64
}

// Server 实现 GatewayInternalService，供 Django 控制面与可选的对等网关 relay 使用。
type Server struct {
	internalv1.UnimplementedGatewayInternalServiceServer

	secret    string
	tunnels   *tunnel.Manager
	proxyEng  *proxy.Engine
	telemetry TelemetryStatsProvider
	relaySrv  internalv1.GatewayRelayServer
	startedAt time.Time
}

// SetRelayServer 绑定单跳对等 GatewayRelayServer，使其共享内部密钥认证与 panic 恢复。
func (s *Server) SetRelayServer(relay internalv1.GatewayRelayServer) {
	s.relaySrv = relay
}

// NewServer 创建 GatewayInternalService 服务端。
func NewServer(secret string, tunnels *tunnel.Manager, proxyEng *proxy.Engine, telemetry TelemetryStatsProvider) *Server {
	return &Server{
		secret:    secret,
		tunnels:   tunnels,
		proxyEng:  proxyEng,
		telemetry: telemetry,
		startedAt: time.Now(),
	}
}

// NewGRPCServer 构造 gRPC 服务端，对所有 unary 与 stream RPC 强制校验 x-tenon-gateway-secret。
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

// NewRelayGRPCServer 在独立的 mTLS 监听器上只服务对等 relay。
// 旧版面板控制监听器不暴露 GatewayRelay。
func (s *Server) NewRelayGRPCServer(maxRecvMsgSize int, tlsConfig *tls.Config) (*grpc.Server, error) {
	// relay 强制要求双向认证 TLS：TLS1.3+、服务端证书、客户端证书校验缺一不可，
	// 防止把仅服务端认证的明文/单向 TLS 监听器误当成 relay 入口。
	if s.relaySrv == nil || tlsConfig == nil || tlsConfig.MinVersion < tls.VersionTLS13 ||
		tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert || tlsConfig.ClientCAs == nil ||
		len(tlsConfig.Certificates) == 0 {
		return nil, errors.New("peer relay requires mutually authenticated TLS")
	}
	if maxRecvMsgSize <= 0 {
		maxRecvMsgSize = 32 * 1024 * 1024
	}
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsConfig.Clone())),
		grpc.MaxRecvMsgSize(maxRecvMsgSize),
		grpc.MaxSendMsgSize(maxRecvMsgSize),
		grpc.StreamInterceptor(withStreamRecovery(s.streamAuthInterceptor)),
	)
	internalv1.RegisterGatewayRelayServer(srv, s.relaySrv)
	return srv, nil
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

// authorize 校验请求头中的共享密钥；密钥未配置时拒绝所有请求（fail-closed）。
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

// unaryAuthInterceptor 对一元 RPC 先做密钥校验再放行。
func (s *Server) unaryAuthInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if err := s.authorize(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

// streamAuthInterceptor 对流式 RPC 先做密钥校验再放行。
func (s *Server) streamAuthInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := s.authorize(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

// InvokeNodeUnary 把原始 protobuf 一元调用派发到目标节点。
func (s *Server) InvokeNodeUnary(ctx context.Context, req *internalv1.InvokeNodeUnaryRequest) (*internalv1.InvokeNodeUnaryResponse, error) {
	return s.proxyEng.InvokeUnary(ctx, req)
}

// InvokeNodeServerStream 把原始 protobuf 服务端流式调用派发到目标节点。
func (s *Server) InvokeNodeServerStream(req *internalv1.InvokeNodeServerStreamRequest, stream grpc.ServerStreamingServer[internalv1.InvokeNodeStreamChunk]) error {
	return s.proxyEng.InvokeServerStream(req, stream)
}

// DisconnectNode 关闭目标节点的活跃隧道并清理其路由。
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

// GetGatewayStats 返回网关实时的隧道与吞吐统计；同时下发输出批次/缺口防护头，
// 让下游按批次与缺口语义消费响应。
func (s *Server) GetGatewayStats(ctx context.Context, req *internalv1.GetGatewayStatsRequest) (*internalv1.GetGatewayStatsResponse, error) {
	_ = grpc.SetHeader(ctx, metadata.Pairs("x-tenon-output-batch-guard", "1", "x-tenon-output-gap-guard", "1", "x-tenon-output-gap-probe-guard", "1"))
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
