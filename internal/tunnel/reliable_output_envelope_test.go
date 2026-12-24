package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"os"
	"strings"
	"tenon/gateway/internal/events"
	"tenon/gateway/internal/pki"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
	"testing"
)

func TestReliableOutputRejectsPlaintextBeforeRedis(t *testing.T) {
	node := "11111111-1111-1111-1111-111111111111"
	job := "22222222-2222-2222-2222-222222222222"
	handle := "dispatch-" + strings.Repeat("a", 64)
	var rdb *redis.Client
	if socket := os.Getenv("TENON_TEST_REDIS_SOCKET"); socket != "" {
		rdb = redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	} else {
		rdb = redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	}
	defer rdb.Close()
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: &pki.NodeAuthInfo{NodeUUID: node, CertSerial: "test"}})
	m := NewManager(Options{GatewayID: "test-encrypted-output", Events: events.NewPublisher(rdb, "test-encrypted-output")})
	action := "plugin:training-runner-venv:output_frame"
	envelope := map[string]any{"version": 1, "job_id": job, "request_id": handle, "seq": 0, "stream": "stdout", "stream_offset": 0,
		"key_id": strings.Repeat("a", 64), "ephemeral_public": strings.Repeat("b", 64), "nonce": strings.Repeat("c", 24),
		"ciphertext_b64": base64.StdEncoding.EncodeToString([]byte("synthetic encrypted bytes"))}
	encoded, _ := json.Marshal(envelope)
	if path := os.Getenv("TENON_TEST_ENVELOPE_PATH"); path != "" {
		var err error
		encoded, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	request := func(a, payload, uuid string) *gatewayv1.AsyncNodeEvent {
		return &gatewayv1.AsyncNodeEvent{NodeUuid: uuid, Event: &gatewayv1.AsyncNodeEvent_PluginNodeAction{
			PluginNodeAction: &gatewayv1.PluginNodeActionEvent{Action: a, PayloadJson: payload}}}
	}
	before, err := rdb.XLen(ctx, events.StreamGatewayEvents).Result()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{action, `{"bytes_b64":"CANARY-PLAIN"}`},
		{action + " ", string(encoded)},
		{action, strings.Replace(string(encoded), "{", `{"ciphertext_b64":"CANARY-DUPLICATE",`, 1)},
		{action, strings.Replace(string(encoded), `"seq":0`, `"seq":null`, 1)},
	} {
		if _, err := m.ReportEvent(ctx, request(pair[0], pair[1], node)); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected rejected malformed reliable envelope; code=%v", status.Code(err))
		}
	}
	if count, _ := rdb.XLen(ctx, events.StreamGatewayEvents).Result(); count != before {
		t.Fatal("malformed output was persisted")
	}
	if _, err := m.ReportEvent(ctx, request(action, string(encoded), job)); status.Code(err) != codes.PermissionDenied {
		t.Fatal("wrong authenticated node accepted")
	}
	if _, err := m.ReportEvent(ctx, request(action, string(encoded), node)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReportEvent(ctx, request("plugin:training-runner-venv:output", `{"legacy":true}`, node)); err != nil {
		t.Fatal("legacy action rejected")
	}
	entry, err := rdb.XRevRangeN(ctx, events.StreamGatewayEvents, "+", "-", 2).Result()
	if err != nil || len(entry) != 2 {
		t.Fatal("expected ciphertext and compatible legacy event")
	}
	if strings.Contains(entry[1].Values["payload"].(string), "CANARY-PLAIN") || strings.Contains(entry[1].Values["payload"].(string), "bytes_b64") {
		t.Fatal("plaintext fields persisted")
	}
}
