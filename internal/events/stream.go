// Package events 把网关事件、业务日志批次与遥测降级批次发布到 Redis Stream，
// 供 Panel 侧消费。所有发布路径都带容量上限（MaxLen 近似裁剪）防止 Stream 无限膨胀；
// 业务日志批次例外——不裁剪，保证未确认批次不丢失。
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
	// StreamGatewayEvents 承载节点生命周期、异步事件、告警迁移与终端审计事件的 Redis Stream。
	StreamGatewayEvents = "sm:gateway:events"
	// StreamTelemetryFallback 是 TDengine 不可用时序列化遥测批次的降级 Redis Stream。
	StreamTelemetryFallback = "sm:gateway:telemetry_fallback"
	// StreamBusinessLogs 是已校验业务日志输出批次的专用 Redis Stream。
	StreamBusinessLogs = "sm:gateway:logs:v1"

	defaultEventsMaxLen   = 100000
	defaultFallbackMaxLen = 200000
)

// Publisher 把网关事件、业务日志批次与遥测降级批次发布到 Redis Stream。
type Publisher struct {
	rdb       redis.Cmdable
	gatewayID string
}

// NewPublisher 创建 Redis Stream 事件发布器。
func NewPublisher(rdb redis.Cmdable, gatewayID string) *Publisher {
	return &Publisher{
		rdb:       rdb,
		gatewayID: gatewayID,
	}
}

// PublishEvent 经 XADD 向 sm:gateway:events 发布一条事件条目。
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

// PublishBusinessLogBatch 把已校验的业务日志输出批次直接发布到 sm:gateway:logs:v1。
// 与通用事件不同，这里不做盲目 MAXLEN 裁剪，避免丢弃未确认的日志批次；
// 失败立即返回，让节点保留本地暂存并按退避重试。
func (p *Publisher) PublishBusinessLogBatch(ctx context.Context, eventType, nodeUUID string, payload any) (string, error) {
	if p == nil || p.rdb == nil {
		return "", errors.New("business log publisher redis client is nil")
	}
	if eventType == "" {
		return "", errors.New("event_type is required")
	}
	payloadStr, err := encodePayload(payload)
	if err != nil {
		return "", fmt.Errorf("encode business log payload: %w", err)
	}
	return p.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: StreamBusinessLogs,
		Values: map[string]any{
			"event_type": eventType,
			"node_uuid":  nodeUUID,
			"gateway_id": p.gatewayID,
			"ts_ms":      time.Now().UnixMilli(),
			"payload":    payloadStr,
		},
	}).Result()
}

// ErrInventoryRouteLost 表示已认证上行链路在发布前已被其他连接取代（路由所有权丢失）。
var ErrInventoryRouteLost = errors.New("inventory route ownership lost")

// ownedInventoryScript 在单个 Redis 原子点内校验路由所有者并追加清单事件：
// gateway_id / conn_epoch / owner_token 三者任一不匹配即拒绝（返回空串），
// 防止旧连接在路由被新连接接管后仍向事件流写入清单。
var ownedInventoryScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'gateway_id') ~= ARGV[1]
  or redis.call('HGET', KEYS[1], 'conn_epoch') ~= ARGV[2]
  or redis.call('HGET', KEYS[1], 'owner_token') ~= ARGV[3] then
 return ''
end
return redis.call('XADD', KEYS[2], 'MAXLEN', '~', ARGV[4], '*',
 'event_type', 'node.inventory_reported',
 'node_uuid', ARGV[5],
 'gateway_id', ARGV[1],
 'ts_ms', ARGV[6],
 'payload', ARGV[7])
`)

// PublishOwnedInventory 在单个 Redis 线性化点内校验所有者并追加其清单事件。
// 返回的 ID 是实际的 Stream 条目 ID；所有权校验失败返回 ErrInventoryRouteLost。
func (p *Publisher) PublishOwnedInventory(ctx context.Context, routeKey, gatewayID, connEpoch, ownerToken, nodeUUID string, payload any) (string, error) {
	if p == nil || p.rdb == nil {
		return "", errors.New("inventory publisher unavailable")
	}
	if gatewayID == "" || gatewayID != p.gatewayID || connEpoch == "" || ownerToken == "" || nodeUUID == "" || routeKey == "" {
		return "", errors.New("inventory owner binding incomplete")
	}
	raw, err := encodePayload(payload)
	if err != nil {
		return "", fmt.Errorf("encode inventory payload: %w", err)
	}
	id, err := ownedInventoryScript.Run(ctx, p.rdb, []string{routeKey, StreamGatewayEvents}, gatewayID, connEpoch, ownerToken, defaultEventsMaxLen, nodeUUID, time.Now().UnixMilli(), raw).Text()
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", ErrInventoryRouteLost
	}
	return id, nil
}

// PublishTelemetryFallback 经 XADD 向 sm:gateway:telemetry_fallback 发布一条降级遥测批次条目。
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

// FallbackGroup 是一组按表聚合的降级遥测行（同一超级表 + 同一节点）。
type FallbackGroup struct {
	Table, NodeUUID string
	Rows            []any
}

// PublishFallbackGroups 把降级遥测分组批量发布到降级 Stream；按 64 条一批走 Redis Pipeline
// 减少往返，逐组返回独立错误（部分失败不阻断其余组）。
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

// fallbackArgs 组装降级 Stream 的 XADD 参数（表名必填，载荷编码复用 encodePayload）。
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

// MarshalProtoJSON 把 protobuf 消息转换为 snake_case 命名的 JSON 字节。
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

// encodePayload 把任意载荷编码为 JSON 字符串：nil/空值归一为 "{}"，
// 字符串/字节/JSON 原样透传，protobuf 走 protojson，其余走 encoding/json。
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
