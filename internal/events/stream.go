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
	if table == "" {
		return "", errors.New("table is required")
	}
	payloadStr, err := encodePayload(payload)
	if err != nil {
		return "", fmt.Errorf("encode telemetry fallback payload: %w", err)
	}
	return p.rdb.XAdd(ctx, &redis.XAddArgs{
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
	}).Result()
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
