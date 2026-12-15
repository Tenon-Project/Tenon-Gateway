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

// RawBytesCodec passes raw protobuf wire payloads through without deserializing/re-marshaling.
type RawBytesCodec struct{}

// Name returns the gRPC content-subtype used with grpc.ForceCodec.
//
// The wire payload is still passed through byte-for-byte; the name must stay
// "proto" because the Python node server validates application/grpc+<subtype>
// against grpclib's ProtoCodec. Returning "raw" makes the node reject every
// proxied call with HTTP 415.
func (RawBytesCodec) Name() string {
	return "proto"
}

// Marshal returns raw wire bytes when v is *[]byte or []byte, or falls back to proto.Marshal.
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

// Unmarshal copies raw wire bytes into *[]byte without allocating or decoding protobuf messages.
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

// SessionLookup resolves a node's active tunnel session and reverse gRPC ClientConn.
type SessionLookup interface {
	GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool)
}

// Engine forwards unary and server-streaming RPCs over reverse node tunnels with zero deserialization
// and per-node bounded concurrency backpressure.
type Engine struct {
	lookup      SessionLookup
	maxInflight int32

	mu         sync.Mutex
	nodeLimits map[string]*nodeLimiter

	totalReverseRPCs atomic.Uint64
}

type nodeLimiter struct {
	sem chan struct{}
}

const (
	defaultNodeRPCTimeout = 30 * time.Second
	maxNodeRPCTimeout     = 10 * time.Minute
)

// NewEngine creates a new zero-deserialization passthrough Engine.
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

// TotalReverseRPCs returns the cumulative number of dispatched reverse RPCs.
func (e *Engine) TotalReverseRPCs() uint64 {
	return e.totalReverseRPCs.Load()
}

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

// InvokeUnary forwards a raw protobuf unary call to the node's reverse ClientConn.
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

// InvokeServerStream forwards a raw protobuf server-streaming RPC to the node's reverse ClientConn.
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

func methodName(fullMethod string) string {
	separator := strings.LastIndexByte(fullMethod, '/')
	if separator < 0 || separator == len(fullMethod)-1 {
		return ""
	}
	return fullMethod[separator+1:]
}

func buildOutgoingMetadataContext(ctx context.Context, actorUserID, traceID string, forward map[string]string) context.Context {
	pairs := make([]string, 0, len(forward)*2+4)
	for k, v := range forward {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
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
