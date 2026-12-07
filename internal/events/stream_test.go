package events

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
)

func TestPublisherPublishEventAndFallback(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	pub := NewPublisher(rdb, "gw-unit-1")
	ctx := context.Background()

	id1, err := pub.PublishEvent(ctx, "node.online", "11111111-1111-1111-1111-111111111111", map[string]any{
		"conn_epoch": "epoch-1",
	})
	if err != nil || id1 == "" {
		t.Fatalf("PublishEvent failed: id=%q err=%v", id1, err)
	}

	protoMsg := &gatewayv1.AsyncNodeEvent{
		NodeUuid: "11111111-1111-1111-1111-111111111111",
		EventId:  "ev-1",
	}
	if _, err := pub.PublishEvent(ctx, "node.async_event", "11111111-1111-1111-1111-111111111111", protoMsg); err != nil {
		t.Fatalf("PublishEvent proto failed: %v", err)
	}

	id2, err := pub.PublishTelemetryFallback(ctx, "st_node_usage", "11111111-1111-1111-1111-111111111111", map[string]any{
		"rows": []int{1, 2},
	})
	if err != nil || id2 == "" {
		t.Fatalf("PublishTelemetryFallback failed: id=%q err=%v", id2, err)
	}

	entries, err := rdb.XRange(ctx, StreamGatewayEvents, "-", "+").Result()
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 gateway event entries, got %d err=%v", len(entries), err)
	}
	if entries[0].Values["event_type"] != "node.online" {
		t.Fatalf("unexpected event_type: %v", entries[0].Values["event_type"])
	}
	if entries[0].Values["gateway_id"] != "gw-unit-1" {
		t.Fatalf("unexpected gateway_id: %v", entries[0].Values["gateway_id"])
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(entries[1].Values["payload"].(string)), &parsed); err != nil {
		t.Fatalf("invalid protojson payload: %v", err)
	}
	if parsed["node_uuid"] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("expected snake_case node_uuid in protojson, got %v", parsed)
	}

	fbEntries, err := rdb.XRange(ctx, StreamTelemetryFallback, "-", "+").Result()
	if err != nil || len(fbEntries) != 1 {
		t.Fatalf("expected 1 fallback entry, got %d err=%v", len(fbEntries), err)
	}
	if fbEntries[0].Values["table"] != "st_node_usage" {
		t.Fatalf("unexpected fallback table: %v", fbEntries[0].Values["table"])
	}
}
