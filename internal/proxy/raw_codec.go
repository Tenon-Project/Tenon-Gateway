// Package proxy 实现 Panel→Node 的 RPC 反向代理引擎：把控制面的原始 protobuf
// 调用经节点反向隧道透传到节点，全程零反序列化（RawBytesCodec 字节级直通），
// 并按节点做有界并发背压与方法策略白名单校验。
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"tenon/gateway/internal/contract"
	"tenon/gateway/internal/tunnel"
	internalv1 "tenon/gateway/pkg/tenonproto/tenon/internalapi"
)

// RawBytesCodec 让原始 protobuf wire 字节直通，不做反序列化/再序列化。
type RawBytesCodec struct{}

// Name 返回与 grpc.ForceCodec 搭配使用的 gRPC content-subtype。
//
// wire 载荷仍逐字节透传；名称必须保持 "proto"，因为 Python 节点服务端
// 用 grpclib 的 ProtoCodec 校验 application/grpc+<subtype>。返回 "raw"
// 会让节点以 HTTP 415 拒绝每一个代理调用。
func (RawBytesCodec) Name() string {
	return "proto"
}

// Marshal 在 v 为 *[]byte 或 []byte 时返回原始 wire 字节，否则回落 proto.Marshal。
func (RawBytesCodec) Marshal(v any) ([]byte, error) {
	switch val := v.(type) {
	case []byte:
		return val, nil
	case *[]byte:
		if val == nil {
			return nil, nil
		}
		return *val, nil
	case proto.Message:
		return proto.Marshal(val)
	default:
		return nil, fmt.Errorf("raw codec cannot marshal type %T", v)
	}
}

// Unmarshal 把原始 wire 字节拷贝进 *[]byte，不分配也不解码 protobuf 消息。
func (RawBytesCodec) Unmarshal(data []byte, v any) error {
	switch dst := v.(type) {
	case *[]byte:
		if dst == nil {
			return errors.New("nil *[]byte destination")
		}
		buf := make([]byte, len(data))
		copy(buf, data)
		*dst = buf
		return nil
	case proto.Message:
		return proto.Unmarshal(data, dst)
	default:
		return fmt.Errorf("raw codec cannot unmarshal into %T", v)
	}
}

var _ encoding.Codec = RawBytesCodec{}

// SessionLookup 解析节点当前活跃的隧道会话与反向 gRPC ClientConn。
type SessionLookup interface {
	GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool)
}

// Engine 经反向节点隧道透传一元与服务端流式 RPC，零反序列化，
// 并按节点做有界并发背压。
type Engine struct {
	lookup      SessionLookup
	maxInflight int32

	mu         sync.Mutex
	nodeLimits map[string]*nodeLimiter

	totalReverseRPCs atomic.Uint64
}

// nodeLimiter 是单个节点的并发闸门（容量即该节点最大在途 RPC 数）。
type nodeLimiter struct {
	sem chan struct{}
}

const (
	defaultNodeRPCTimeout = 30 * time.Second
	maxNodeRPCTimeout     = 10 * time.Minute
)

// NewEngine 创建零反序列化直通代理引擎；每节点在途上限缺省 64。
func NewEngine(lookup SessionLookup, maxInflightPerNode int) *Engine {
	if maxInflightPerNode <= 0 {
		maxInflightPerNode = 64
	}
	return &Engine{
		lookup:      lookup,
		maxInflight: int32(maxInflightPerNode),
		nodeLimits:  make(map[string]*nodeLimiter),
	}
}

// TotalReverseRPCs 返回累计派发的反向 RPC 数。
func (e *Engine) TotalReverseRPCs() uint64 {
	return e.totalReverseRPCs.Load()
}

// acquireSlot 尝试占用节点并发槽位；满员立即返回 ResourceExhausted（不排队），
// 成功时同步增加会话活跃流计数，返回的释放函数负责归还槽位与计数。
func (e *Engine) acquireSlot(nodeUUID string, sess *tunnel.NodeSession) (func(), error) {
	lim := e.limiterFor(nodeUUID)
	select {
	case lim.sem <- struct{}{}:
		if sess != nil {
			sess.AddActiveStreams(1)
		}
		return func() {
			if sess != nil {
				sess.AddActiveStreams(-1)
			}
			<-lim.sem
		}, nil
	default:
		return nil, status.Errorf(codes.ResourceExhausted, "node %s max inflight limit (%d) reached", nodeUUID, e.maxInflight)
	}
}

// limiterFor 按归一化（小写去空白）节点 UUID 惰性创建并返回并发闸门。
func (e *Engine) limiterFor(nodeUUID string) *nodeLimiter {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	e.mu.Lock()
	lim := e.nodeLimits[norm]
	if lim == nil {
		lim = &nodeLimiter{sem: make(chan struct{}, e.maxInflight)}
		e.nodeLimits[norm] = lim
	}
	e.mu.Unlock()
	return lim
}

// OutputBatchGuardHeader 是输出批次协议守卫头：值为 "version[:epoch]"，
// 用于在发送前校验节点协议版本（31/32）与可选的绑定连接纪元。
const OutputBatchGuardHeader = "!tenon-internal-output-batch-min-version"

// OutputBatchGuardMismatch 是守卫校验失败（节点协议版本或连接纪元不符）时的错误消息。
const OutputBatchGuardMismatch = "tenon-output-batch-guard: node protocol mismatch before send"

// InvokeUnary 把原始 protobuf 一元调用转发到节点的反向 ClientConn：
// 先过方法策略白名单（仅 tenon.node.v1.* 且非流式），再校验输出批次守卫，
// 然后占用并发槽位、按策略超时派发，响应字节原样回传。
func (e *Engine) InvokeUnary(ctx context.Context, req *internalv1.InvokeNodeUnaryRequest) (*internalv1.InvokeNodeUnaryResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is nil")
	}
	nodeUUID := strings.ToLower(strings.TrimSpace(req.NodeUuid))
	if nodeUUID == "" {
		return nil, status.Error(codes.InvalidArgument, "node_uuid is required")
	}
	policy, allowed := contract.LookupActiveMethodPolicy(req.FullMethod)
	if !allowed || !strings.HasPrefix(policy.Service, "tenon.node.v1.") {
		return nil, status.Errorf(codes.PermissionDenied, "method %q is not an allowed node RPC", req.FullMethod)
	}
	if policy.ClientStreaming || policy.ServerStreaming {
		return nil, status.Errorf(codes.InvalidArgument, "method %q is streaming, use InvokeNodeServerStream", req.FullMethod)
	}

	sess, cc, connected := e.lookup.GetReverseClientConn(nodeUUID)
	if !connected || cc == nil {
		return nil, status.Errorf(codes.Unavailable, "node %s tunnel is not connected", nodeUUID)
	}

	if guard, ok := req.ForwardMetadata[OutputBatchGuardHeader]; ok {
		version, epoch, boundEpoch := strings.Cut(guard, ":")
		if req.FullMethod != "/tenon.node.v1.PluginService/Invoke" || (version != "31" && version != "32") ||
			(boundEpoch && (version != "32" || len(epoch) == 0 || len(epoch) > 64)) {
			return nil, status.Error(codes.InvalidArgument, "invalid output batch protocol guard")
		}
		minimum := uint32(31)
		if version == "32" {
			minimum = 32
		}
		if sess == nil || sess.ProtocolVersion < minimum || (boundEpoch && sess.ConnEpoch != epoch) {
			return nil, status.Error(codes.FailedPrecondition, OutputBatchGuardMismatch)
		}
	}

	release, err := e.acquireSlot(nodeUUID, sess)
	if err != nil {
		return nil, err
	}
	defer release()

	e.totalReverseRPCs.Add(1)

	callCtx := ctx
	var cancel context.CancelFunc
	callCtx, cancel = context.WithTimeout(ctx, resolveRPCTimeout(req.FullMethod, req.TimeoutMs, policy.DefaultTimeoutMs))
	defer cancel()

	callCtx = buildOutgoingMetadataContext(callCtx, req.ActorUserId, req.TraceId, req.ForwardMetadata)

	start := time.Now()
	var respBytes []byte
	invokeErr := cc.Invoke(callCtx, req.FullMethod, req.RequestProtobuf, &respBytes, grpc.ForceCodec(RawBytesCodec{}))
	latencyMs := uint64(time.Since(start).Milliseconds())

	if invokeErr != nil {
		st, _ := status.FromError(invokeErr)
		if st.Code() == codes.Unavailable {
			return nil, status.Errorf(codes.Unavailable, "node %s tunnel unavailable: %s", nodeUUID, st.Message())
		}
		return &internalv1.InvokeNodeUnaryResponse{
			Ok:           false,
			GrpcCode:     int32(st.Code()),
			ErrorMessage: st.Message(),
			LatencyMs:    latencyMs,
		}, nil
	}

	return &internalv1.InvokeNodeUnaryResponse{
		Ok:               true,
		GrpcCode:         int32(codes.OK),
		ResponseProtobuf: respBytes,
		LatencyMs:        latencyMs,
	}, nil
}

// InvokeServerStream 把原始 protobuf 服务端流式 RPC 转发到节点的反向 ClientConn：
// 逐块接收节点响应并以 seq 递增的 chunk 流回给调用方；流中非 Unavailable 的错误
// 以 Eof + 错误码收尾（不中断整个流），保证调用方能看到部分结果与失败原因。
func (e *Engine) InvokeServerStream(req *internalv1.InvokeNodeServerStreamRequest, outStream grpc.ServerStreamingServer[internalv1.InvokeNodeStreamChunk]) error {
	if req == nil {
		return status.Error(codes.InvalidArgument, "request is nil")
	}
	nodeUUID := strings.ToLower(strings.TrimSpace(req.NodeUuid))
	if nodeUUID == "" {
		return status.Error(codes.InvalidArgument, "node_uuid is required")
	}
	policy, allowed := contract.LookupActiveMethodPolicy(req.FullMethod)
	if !allowed || !strings.HasPrefix(policy.Service, "tenon.node.v1.") {
		return status.Errorf(codes.PermissionDenied, "method %q is not an allowed node RPC", req.FullMethod)
	}
	if !policy.ServerStreaming || policy.ClientStreaming {
		return status.Errorf(codes.InvalidArgument, "method %q is not a server-streaming RPC", req.FullMethod)
	}

	sess, cc, connected := e.lookup.GetReverseClientConn(nodeUUID)
	if !connected || cc == nil {
		return status.Errorf(codes.Unavailable, "node %s tunnel is not connected", nodeUUID)
	}

	release, err := e.acquireSlot(nodeUUID, sess)
	if err != nil {
		return err
	}
	defer release()

	e.totalReverseRPCs.Add(1)

	callCtx := outStream.Context()
	callCtx, cancel := context.WithTimeout(callCtx, resolveRPCTimeout(req.FullMethod, req.TimeoutMs, policy.DefaultTimeoutMs))
	defer cancel()

	callCtx = buildOutgoingMetadataContext(callCtx, req.ActorUserId, req.TraceId, req.ForwardMetadata)

	desc := &grpc.StreamDesc{
		StreamName:    methodName(req.FullMethod),
		ServerStreams: true,
	}
	cs, err := cc.NewStream(callCtx, desc, req.FullMethod, grpc.ForceCodec(RawBytesCodec{}))
	if err != nil {
		st, _ := status.FromError(err)
		if st.Code() == codes.Unavailable {
			return status.Errorf(codes.Unavailable, "node %s tunnel unavailable: %s", nodeUUID, st.Message())
		}
		return status.Errorf(st.Code(), "open node stream: %s", st.Message())
	}

	if err := cs.SendMsg(req.RequestProtobuf); err != nil {
		st, _ := status.FromError(err)
		if st.Code() == codes.Unavailable {
			return status.Errorf(codes.Unavailable, "node %s tunnel unavailable: %s", nodeUUID, st.Message())
		}
		return status.Errorf(st.Code(), "send request to node stream: %s", st.Message())
	}
	if err := cs.CloseSend(); err != nil {
		st, _ := status.FromError(err)
		return status.Errorf(st.Code(), "close send on node stream: %s", st.Message())
	}

	var seq uint64
	for {
		var chunk []byte
		recvErr := cs.RecvMsg(&chunk)
		if recvErr == io.EOF {
			return outStream.Send(&internalv1.InvokeNodeStreamChunk{
				Seq:      seq,
				Eof:      true,
				GrpcCode: int32(codes.OK),
			})
		}
		if recvErr != nil {
			st, _ := status.FromError(recvErr)
			if st.Code() == codes.Unavailable {
				return status.Errorf(codes.Unavailable, "node %s tunnel unavailable: %s", nodeUUID, st.Message())
			}
			_ = outStream.Send(&internalv1.InvokeNodeStreamChunk{
				Seq:          seq,
				Eof:          true,
				GrpcCode:     int32(st.Code()),
				ErrorMessage: st.Message(),
			})
			return nil
		}
		seq++
		if err := outStream.Send(&internalv1.InvokeNodeStreamChunk{
			Seq:              seq,
			ResponseProtobuf: chunk,
			Eof:              false,
		}); err != nil {
			return err
		}
	}
}

// resolveRPCTimeout 解析单次 RPC 超时：请求未指定时用策略默认值，再缺省 30s；
// 上限默认 10 分钟，PluginService/Invoke 例外放宽到 1 小时（长任务调用）。
func resolveRPCTimeout(method string, timeoutMs, defaultTimeoutMs uint32) time.Duration {
	if timeoutMs == 0 {
		timeoutMs = defaultTimeoutMs
		if timeoutMs == 0 {
			return defaultNodeRPCTimeout
		}
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	limit := maxNodeRPCTimeout
	if method == "/tenon.node.v1.PluginService/Invoke" {
		limit = time.Hour
	}
	if timeout > limit {
		return limit
	}
	return timeout
}

// methodName 从完整方法名（/pkg.Svc/Method）中取出方法名部分。
func methodName(fullMethod string) string {
	separator := strings.LastIndexByte(fullMethod, '/')
	if separator < 0 || separator == len(fullMethod)-1 {
		return ""
	}
	return fullMethod[separator+1:]
}

// buildOutgoingMetadataContext 组装发往节点的出站元数据：透传 ForwardMetadata
// （键小写化，守卫头除外），并附加操作者用户 ID 与追踪 ID 供节点侧审计。
func buildOutgoingMetadataContext(ctx context.Context, actorUserID, traceID string, forward map[string]string) context.Context {
	pairs := make([]string, 0, len(forward)*2+4)
	for k, v := range forward {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == OutputBatchGuardHeader {
			continue
		}
		pairs = append(pairs, lk, v)
	}
	if actorUserID != "" {
		pairs = append(pairs, "x-tenon-actor-user-id", actorUserID)
	}
	if traceID != "" {
		pairs = append(pairs, "x-tenon-trace-id", traceID)
	}
	if len(pairs) == 0 {
		return ctx
	}
	return metadata.NewOutgoingContext(ctx, metadata.Pairs(pairs...))
}
