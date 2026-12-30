package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const (
	// StreamGatewayEvents is the Redis Stream for node lifecycle, async events, alarm transitions, and terminal audit events.
	StreamGatewayEvents = "sm:gateway:events"
	// StreamTelemetryFallback is the Redis Stream for serialized telemetry batches when TDengine is unavailable.
	StreamTelemetryFallback = "sm:gateway:telemetry_fallback"

	defaultEventsMaxLen   = 100000
	defaultFallbackMaxLen = 200000
)

// Publisher publishes gateway events and telemetry fallback batches into Redis Streams.
type Publisher struct {
	rdb       redis.Cmdable
	gatewayID string
}

// NewPublisher creates a new Redis Stream event publisher.
func NewPublisher(rdb redis.Cmdable, gatewayID string) *Publisher {
	return &Publisher{
		rdb:       rdb,
		gatewayID: gatewayID,
	}
}

// PublishEvent emits an event entry to sm:gateway:events via XADD.
func (p *Publisher) PublishEvent(ctx context.Context, eventType, nodeUUID string, payload any) (string, error) {
	if p == nil || p.rdb == nil {
		return "", errors.New("events publisher redis client is nil")
	}
	if eventType == "" {
		return "", errors.New("event_type is required")
	}
	payloadStr, err := encodePayload(payload)
	if err != nil {
		return "", fmt.Errorf("encode event payload: %w", err)
	}
	return p.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: StreamGatewayEvents,
		MaxLen: defaultEventsMaxLen,
		Approx: true,
		Values: map[string]any{
			"event_type": eventType,
			"node_uuid":  nodeUUID,
			"gateway_id": p.gatewayID,
			"ts_ms":      time.Now().UnixMilli(),
			"payload":    payloadStr,
		},
	}).Result()
}

// PublishTelemetryFallback emits a degraded telemetry batch entry to sm:gateway:telemetry_fallback via XADD.
func (p *Publisher) PublishTelemetryFallback(ctx context.Context, table, nodeUUID string, payload any) (string, error) {
	if p == nil || p.rdb == nil {
		return "", errors.New("events publisher redis client is nil")
	}
	args, err := p.fallbackArgs(table, nodeUUID, payload)
	if err != nil {
		return "", err
	}
	return p.rdb.XAdd(ctx, args).Result()
}

type FallbackGroup struct {
	Table, NodeUUID string
	Rows            []any
}

func (p *Publisher) PublishFallbackGroups(ctx context.Context, groups []FallbackGroup) []error {
	results := make([]error, len(groups))
	for start := 0; start < len(groups); start += 64 {
		end := min(start+64, len(groups))
		if p == nil || p.rdb == nil {
			for i := start; i < end; i++ {
				results[i] = errors.New("fallback publisher unavailable")
			}
			continue
		}
		pipe := p.rdb.Pipeline()
		cmds := make([]*redis.StringCmd, end-start)
		for i, g := range groups[start:end] {
			args, err := p.fallbackArgs(g.Table, g.NodeUUID, map[string]any{"table": g.Table, "node_uuid": g.NodeUUID, "rows": g.Rows})
			if err != nil {
				results[start+i] = err
				continue
			}
			cmds[i] = pipe.XAdd(ctx, args)
		}
		_, _ = pipe.Exec(ctx)
		for i, cmd := range cmds {
			if cmd != nil {
				results[start+i] = cmd.Err()
			}
		}
	}
	return results
}

func (p *Publisher) fallbackArgs(table, nodeUUID string, payload any) (*redis.XAddArgs, error) {
	if table == "" {
		return nil, errors.New("table is required")
	}
	payloadStr, err := encodePayload(payload)
	if err != nil {
		return nil, fmt.Errorf("encode telemetry fallback payload: %w", err)
	}
	return &redis.XAddArgs{
		Stream: StreamTelemetryFallback,
		MaxLen: defaultFallbackMaxLen,
		Approx: true,
		Values: map[string]any{
			"table":      table,
			"node_uuid":  nodeUUID,
			"gateway_id": p.gatewayID,
			"ts_ms":      time.Now().UnixMilli(),
			"payload":    payloadStr,
		},
	}, nil
}

// MarshalProtoJSON converts a protobuf message into snake_case JSON bytes.
func MarshalProtoJSON(msg proto.Message) (json.RawMessage, error) {
	if msg == nil {
		return json.RawMessage("{}"), nil
	}
	raw, err := (protojson.MarshalOptions{
		UseProtoNames:   true,
		EmitUnpopulated: false,
	}).Marshal(msg)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func encodePayload(payload any) (string, error) {
	switch v := payload.(type) {
	case nil:
		return "{}", nil
	case string:
		if v == "" {
			return "{}", nil
		}
		return v, nil
	case []byte:
		if len(v) == 0 {
			return "{}", nil
		}
		return string(v), nil
	case json.RawMessage:
		if len(v) == 0 {
			return "{}", nil
		}
		return string(v), nil
	case proto.Message:
		raw, err := MarshalProtoJSON(v)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
}
