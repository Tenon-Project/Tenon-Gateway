package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"tenon/gateway/internal/pki"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"tenon/gateway/internal/events"
	commonv1 "tenon/gateway/pkg/tenonproto/tenon/common/v1"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
)

func TestBuildUsageSnapshotUsesNumericCoreIndexKeys(t *testing.T) {
	snapshot := buildUsageSnapshot(
		&gatewayv1.NodeUsageSample{
			CpuUsage:    12.5,
			MemoryTotal: 1000,
			MemoryUsed:  250,
			Loadavg_1M:  0.1,
			Loadavg_5M:  0.2,
			Loadavg_15M: 0.3,
		},
		[]*gatewayv1.CpuCoreSample{
			{CoreIndex: 0, Usage: 11.1},
			{CoreIndex: 3, Usage: 44.4},
		},
		nil,
		nil,
	)

	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var doc struct {
		CpuCore map[string]float64 `json:"cpu_core"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if len(doc.CpuCore) != 2 || doc.CpuCore["0"] != 11.1 || doc.CpuCore["3"] != 44.4 {
		t.Fatalf("expected numeric cpu_core keys, got %s", string(raw))
	}
	if _, exists := doc.CpuCore["CPU 0"]; exists {
		t.Fatalf("unexpected legacy CPU label key in cpu_core: %s", string(raw))
	}
}

func TestValidationRejectsInvalidSamples(t *testing.T) {
	in := NewIngestor(Options{GatewayID: "gw-1"})
	nodeUUID := "11111111-1111-1111-1111-111111111111"

	batch := &gatewayv1.TelemetryBatch{
		BatchSeq: 1,
		SentAtMs: 1700000000000,
		NodeUsages: []*gatewayv1.NodeUsageSample{
			{CpuUsage: 105, Loadavg_1M: 0.1, Loadavg_5M: 0.1, Loadavg_15M: 0.1},                                      // invalid cpu > 100
			{CpuUsage: math.NaN(), Loadavg_1M: 0.1, Loadavg_5M: 0.1, Loadavg_15M: 0.1},                               // invalid NaN
			{CpuUsage: 50, Loadavg_1M: -1, Loadavg_5M: 0.1, Loadavg_15M: 0.1},                                        // invalid negative loadavg
			{CpuUsage: 42.5, MemoryTotal: 1000, MemoryUsed: 400, Loadavg_1M: 0.5, Loadavg_5M: 0.4, Loadavg_15M: 0.3}, // valid
		},
		CpuCores: []*gatewayv1.CpuCoreSample{
			{CoreIndex: -1, Usage: 10},  // invalid
			{CoreIndex: 0, Usage: 150},  // invalid
			{CoreIndex: 0, Usage: 33.3}, // valid
		},
		Networks: []*gatewayv1.NetworkSample{
			{PortName: "bad;port", BytesSent: 1, BytesRecv: 2}, // invalid
			{PortName: "eth0", BytesSent: 100, BytesRecv: 200}, // valid
		},
		AcceleratorProcesses: []*gatewayv1.AcceleratorProcessSample{
			{AcceleratorId: "gpu-0", Pid: 123, ProcessStartTimeNs: 0},    // invalid missing start time
			{AcceleratorId: "gpu-0", Pid: 123, ProcessStartTimeNs: 9999}, // valid
		},
		PluginMetrics: []*gatewayv1.PluginMetricSample{
			{PluginId: "bad plugin", ProjectId: "p1", Stream: "s1", EntityId: "e1", MetricName: "m", Source: "src", NumericValue: 1}, // invalid
			{PluginId: "my-plugin", ProjectId: "proj1", Stream: "metrics", EntityId: "ent1", MetricName: "qps", Source: "agent", Sequence: 1, NumericValue: 12.5},
		},
	}

	accepted := in.ProcessBatch(context.Background(), nodeUUID, batch)
	if accepted != 5 {
		t.Fatalf("expected exactly 5 valid samples accepted, got %d", accepted)
	}
}

func TestSevenTableTDengineWriteAndRedisUsageAndLiveHub(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	var mu sync.Mutex
	var sqlStatements []string
	tdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		sqlStatements = append(sqlStatements, string(body))
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0})
	}))
	defer tdSrv.Close()

	hub := NewLiveHub()
	nodeUUID := "11111111-1111-1111-1111-111111111111"
	liveCh, unsub := hub.Subscribe(nodeUUID)
	defer unsub()

	in := NewIngestor(Options{
		GatewayID:   "gw-1",
		TDengineURL: tdSrv.URL,
		TDengineDB:  "tenon",
		BatchSize:   500,
		Redis:       rdb,
		Events:      events.NewPublisher(rdb, "gw-1"),
		LiveHub:     hub,
	})

	batch := &gatewayv1.TelemetryBatch{
		BatchSeq: 7,
		SentAtMs: 1700000001000,
		NodeUsages: []*gatewayv1.NodeUsageSample{
			{
				CpuUsage:    25.5,
				MemoryTotal: 2000,
				MemoryUsed:  1000,
				SwapUsed:    128,
				DiskIoRead:  1024,
				DiskIoWrite: 2048,
				Loadavg_1M:  1.1,
				Loadavg_5M:  1.2,
				Loadavg_15M: 1.3,
				DiskPartitions: []*commonv1.DiskPartition{
					{Device: "/dev/sda1", MountPoint: "/", FsType: "ext4", Total: 1000, Used: 250, Free: 750},
				},
			},
		},
		CpuCores: []*gatewayv1.CpuCoreSample{{CoreIndex: 0, Usage: 25.5}},
		Networks: []*gatewayv1.NetworkSample{{PortName: "_all", BytesSent: 500, BytesRecv: 600}},
		Accelerators: []*gatewayv1.AcceleratorSample{
			{AcceleratorId: "gpu-0", AcceleratorType: "GPU", Vendor: "nvidia", Name: "L40S", DeviceIndex: 0, HasUsage: true, Usage: 77},
		},
		AcceleratorProcesses: []*gatewayv1.AcceleratorProcessSample{
			{AcceleratorId: "gpu-0", Pid: 4321, ContainerId: "c1", ProcessStartTimeNs: 987654321, HasGpuMemUsedBytes: true, GpuMemUsedBytes: 4096},
		},
		DiskHealths: []*gatewayv1.DiskHealthSample{
			{DeviceFingerprint: "fp-nvme0", HasTemperatureC: true, TemperatureC: 39},
		},
		PluginMetrics: []*gatewayv1.PluginMetricSample{
			{PluginId: "demo", ProjectId: "p1", Stream: "s1", EntityId: "e1", MetricName: "latency_ms", Sequence: 1, NumericValue: 3.14, Source: "agent", Partition: 0},
		},
	}

	accepted := in.ProcessBatch(context.Background(), nodeUUID, batch)
	if accepted != 7 {
		t.Fatalf("expected 7 accepted samples across 7 tables, got %d", accepted)
	}

	// Verify Redis NodeUsageData_<uuid> compatibility
	rawUsage, err := rdb.Get(context.Background(), RedisKeyNodeUsagePrefix+nodeUUID).Result()
	if err != nil {
		t.Fatalf("expected NodeUsageData in Redis: %v", err)
	}
	var usageDoc map[string]any
	if err := json.Unmarshal([]byte(rawUsage), &usageDoc); err != nil {
		t.Fatal(err)
	}
	if usageDoc["cpu_usage"].(float64) != 25.5 || usageDoc["memory_used"].(float64) != 50 {
		t.Fatalf("unexpected NodeUsageData format: %v", usageDoc)
	}

	// Verify local LiveHub received frame
	select {
	case frame := <-liveCh:
		if !strings.Contains(string(frame), "node:update_usage_data") {
			t.Fatalf("unexpected live frame: %s", string(frame))
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for LiveHub frame")
	}

	if err := in.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	mu.Lock()
	joined := strings.Join(sqlStatements, "\n")
	mu.Unlock()

	for _, table := range []string{
		"st_node_usage",
		"st_node_cpu_core",
		"st_node_network",
		"st_node_accelerator",
		"st_node_accelerator_process",
		"st_node_disk_health",
		"st_plugin_metric",
	} {
		if !strings.Contains(joined, table) {
			t.Fatalf("expected SQL batch to reference %s, got:\n%s", table, joined)
		}
	}
}

func TestInFlightRowsKeepBudgetUntilFlushCompletes(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0})
	}))
	defer server.Close()
	in := NewIngestor(Options{TDengineURL: server.URL})
	in.initialized = true
	row := tdRow{table: "usage", nodeUUID: "node", sqlPart: "sample", fallback: 1}
	if !in.enqueueRows([]tdRow{row}) {
		t.Fatal("first admission failed")
	}
	done := make(chan error, 1)
	go func() { done <- in.Flush(context.Background()) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("flush did not start")
	}
	in.bufMu.Lock()
	held := in.pendingRows == 1 && in.pendingBytes > 0 && len(in.buffer) == 0
	in.bufMu.Unlock()
	accepted := in.enqueueRows(make([]tdRow, maxPendingRows))
	close(release)
	if err := <-done; err != nil || !held || accepted {
		t.Fatalf("held=%v accepted=%v err=%v", held, accepted, err)
	}
	if in.pendingRows != 0 || in.pendingBytes != 0 {
		t.Fatal("budget not released")
	}
	in.pendingBytes = maxPendingBytes
	if in.enqueueRows([]tdRow{row}) {
		t.Fatal("exceeded byte limit")
	}
}

func TestFallbackSkipsCommittedChunks(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		code := 0
		if calls > 1 {
			code = 11
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "desc": "test"})
	}))
	defer server.Close()
	in := NewIngestor(Options{TDengineURL: server.URL, Events: events.NewPublisher(rdb, "gw")})
	in.initialized = true
	rows := make([]tdRow, maxSQLChunkRows+1)
	for i := range rows {
		rows[i] = tdRow{table: "usage", nodeUUID: "node", sqlPart: "sample", fallback: i}
	}
	ctx := context.Background()
	if !in.enqueueRows(rows) || in.Flush(ctx) != nil {
		t.Fatal("failed to flush")
	}
	items := rdb.XRange(ctx, events.StreamTelemetryFallback, "-", "+").Val()
	if len(items) != 1 || !strings.Contains(items[0].Values["payload"].(string), `"rows":[200]`) {
		t.Fatal("expected only uncommitted rows")
	}
}

func TestPendingLimitAndPartialFallback(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	in := NewIngestor(Options{Events: events.NewPublisher(rdb, "gw")})
	if in.enqueueRows(make([]tdRow, maxPendingRows+1)) {
		t.Fatal("accepted oversized batch")
	}
	if !in.enqueueRows([]tdRow{{table: "ok", nodeUUID: "node"}, {nodeUUID: "bad"}}) {
		t.Fatal("rejected valid buffer size")
	}
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if in.Flush(ctx) == nil {
			t.Fatal("missing group error")
		}
		if i < 3 && (in.pendingRows != 1 || in.buffer[0].nodeUUID != "bad") {
			t.Fatal("expected only failed group to be retried")
		}
	}
	if in.pendingRows != 0 || in.pendingBytes != 0 || rdb.XLen(ctx, events.StreamTelemetryFallback).Val() != 1 {
		t.Fatal("incorrect retry accounting")
	}
}

func TestTDengineDegradationAndFallbackStream(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	// TDengine returns code 11 (unable to establish connection)
	tdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 11, "desc": "Unable to establish connection"})
	}))
	defer tdSrv.Close()

	nodeUUID := "11111111-1111-1111-1111-111111111111"
	in := NewIngestor(Options{
		GatewayID:   "gw-1",
		TDengineURL: tdSrv.URL,
		TDengineDB:  "tenon",
		DegradedTTL: 300 * time.Second,
		Redis:       rdb,
		Events:      events.NewPublisher(rdb, "gw-1"),
	})

	in.ProcessBatch(context.Background(), nodeUUID, &gatewayv1.TelemetryBatch{
		BatchSeq: 1,
		SentAtMs: 1700000001000,
		NodeUsages: []*gatewayv1.NodeUsageSample{
			{CpuUsage: 10, Loadavg_1M: 0.1, Loadavg_5M: 0.1, Loadavg_15M: 0.1},
		},
		PluginMetrics: []*gatewayv1.PluginMetricSample{
			{PluginId: "demo", ProjectId: "p1", Stream: "metrics", EntityId: "e1", MetricName: "loss", Sequence: 1, NumericValue: 0.5, Source: "agent"},
		},
	})
	if err := in.Flush(context.Background()); err != nil {
		t.Fatalf("Flush fallback failed: %v", err)
	}

	deg, err := rdb.Get(context.Background(), RedisKeyTDengineDegraded).Result()
	if err != nil || deg != "1" {
		t.Fatalf("expected tdengine_degraded=1 in Redis, got %q err=%v", deg, err)
	}

	fb, err := rdb.XRange(context.Background(), events.StreamTelemetryFallback, "-", "+").Result()
	if err != nil || len(fb) != 1 || fb[0].Values["table"] != "st_plugin_metric" {
		t.Fatalf("expected only plugin fallback in %s, got %v err=%v", events.StreamTelemetryFallback, fb, err)
	}
	if in.HistoryDropCounts()["node_usage"] != 1 {
		t.Fatal("discarded node history not counted")
	}
}

func TestEdgeAlarmTransitionStateMachine(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	nodeUUID := "11111111-1111-1111-1111-111111111111"
	ruleJSON, _ := json.Marshal(AlarmRule{
		Enable:               true,
		ConsecutiveThreshold: 3,
		CPU:                  ThresholdRule{Enable: true, Threshold: 80},
	})
	if err := rdb.Set(context.Background(), RedisKeyAlarmRulePrefix+nodeUUID, string(ruleJSON), 0).Err(); err != nil {
		t.Fatal(err)
	}

	in := NewIngestor(Options{
		GatewayID: "gw-1",
		Redis:     rdb,
		Events:    events.NewPublisher(rdb, "gw-1"),
	})

	sendCPU := func(cpu float64) {
		in.ProcessBatch(context.Background(), nodeUUID, &gatewayv1.TelemetryBatch{
			SentAtMs: time.Now().UnixMilli(),
			NodeUsages: []*gatewayv1.NodeUsageSample{
				{CpuUsage: cpu, Loadavg_1M: 0.1, Loadavg_5M: 0.1, Loadavg_15M: 0.1},
			},
		})
	}

	// 2 consecutive breaches -> not yet alerting
	sendCPU(85)
	sendCPU(90)
	evs, _ := rdb.XRange(context.Background(), events.StreamGatewayEvents, "-", "+").Result()
	if len(evs) != 0 {
		t.Fatalf("expected 0 transitions before 3 consecutive breaches, got %d", len(evs))
	}

	// 3rd breach -> normal -> alerting transition; 4th/5th breach -> no duplicate event
	sendCPU(92)
	sendCPU(95)
	sendCPU(91)
	evs, _ = rdb.XRange(context.Background(), events.StreamGatewayEvents, "-", "+").Result()
	if len(evs) != 1 {
		t.Fatalf("expected exactly 1 transition on normal->alerting edge, got %d", len(evs))
	}

	// Recovery -> alerting -> normal transition; second normal -> no duplicate event
	sendCPU(40)
	sendCPU(35)
	evs, _ = rdb.XRange(context.Background(), events.StreamGatewayEvents, "-", "+").Result()
	if len(evs) != 2 {
		t.Fatalf("expected exactly 2 total transitions (trigger + resolve), got %d", len(evs))
	}
	if !strings.Contains(evs[0].Values["payload"].(string), `"to_state":"alerting"`) {
		t.Fatalf("expected first transition to_state=alerting, got %v", evs[0].Values["payload"])
	}
	if !strings.Contains(evs[1].Values["payload"].(string), `"to_state":"normal"`) {
		t.Fatalf("expected second transition to_state=normal, got %v", evs[1].Values["payload"])
	}
}

func TestHistoryBackpressureMaintainsLiveAndAlarmAndRejectsHistoricalAck(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	ctx := context.Background()
	node := "11111111-1111-1111-1111-111111111111"
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 11, "desc": "Unable to establish connection"})
	}))
	defer server.Close()
	hub := NewLiveHub()
	live, unsubscribe := hub.Subscribe(node)
	defer unsubscribe()
	in := NewIngestor(Options{TDengineURL: server.URL, Redis: rdb, Events: events.NewPublisher(rdb, "gw"), LiveHub: hub})
	in.initialized = true
	rule, _ := json.Marshal(AlarmRule{Enable: true, ConsecutiveThreshold: 2, CPU: ThresholdRule{Enable: true, Threshold: 80}})
	if err := rdb.Set(ctx, RedisKeyAlarmRulePrefix+node, rule, 0).Err(); err != nil {
		t.Fatal(err)
	}
	rows := make([]tdRow, maxPendingRows)
	for i := range rows {
		rows[i] = tdRow{table: "usage", nodeUUID: node, sqlPart: "sample", fallback: i}
	}
	if !in.enqueueRows(rows) {
		t.Fatal("cannot fill history budget")
	}
	done := make(chan error, 1)
	go func() { done <- in.Flush(ctx) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("history HTTP flush not started")
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	makeBatch := func(seq uint64, cpu float64) *gatewayv1.TelemetryBatch {
		return &gatewayv1.TelemetryBatch{BatchSeq: seq, SentAtMs: 1700000000000 + int64(seq), NodeUsages: []*gatewayv1.NodeUsageSample{{CpuUsage: cpu}}}
	}
	first := makeBatch(1, 90)
	for i := 0; i < 2; i++ {
		accepted, err := in.processBatch(ctx, node, first)
		if accepted != 0 || status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("bad history ACK %d/%v", accepted, err)
		}
	}
	if got := rdb.Get(ctx, RedisKeyNodeUsagePrefix+node).Val(); !strings.Contains(got, `"cpu_usage":90`) {
		t.Fatalf("realtime Redis missing: %s", got)
	}
	select {
	case msg := <-live:
		if !strings.Contains(string(msg), `"cpu_usage":90`) {
			t.Fatal(string(msg))
		}
	default:
		t.Fatal("no realtime frame")
	}
	select {
	case msg := <-live:
		t.Fatalf("duplicate realtime frame %s", msg)
	default:
	}
	if got := rdb.XLen(ctx, events.StreamGatewayEvents).Val(); got != 0 {
		t.Fatalf("retry incorrectly counts as breach: %d", got)
	}
	second := makeBatch(2, 91)
	if accepted, err := in.processBatch(ctx, node, second); accepted != 0 || status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("bad history ACK %d/%v", accepted, err)
	}
	if got := rdb.XLen(ctx, events.StreamGatewayEvents).Val(); got != 1 {
		t.Fatalf("second distinct measurement should alarm: %d", got)
	}
	if in.pendingRows != maxPendingRows {
		t.Fatal("history budget was enlarged")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if in.pendingRows != 0 || rdb.Get(ctx, RedisKeyTDengineDegraded).Val() != "1" {
		t.Fatal("history not released/degraded")
	}
	if got := rdb.XLen(ctx, events.StreamTelemetryFallback).Val(); got == 0 {
		t.Fatal("history fallback not written")
	}
	if accepted, err := in.processBatch(ctx, node, second); accepted != 1 || err != nil {
		t.Fatalf("history retry not admitted %d/%v", accepted, err)
	}
	if got := rdb.XLen(ctx, events.StreamGatewayEvents).Val(); got != 1 {
		t.Fatalf("history retry caused duplicate alarm %d", got)
	}
	if accepted, err := in.processBatch(ctx, node, makeBatch(3, 40)); accepted != 1 || err != nil {
		t.Fatalf("fresh history rejected %d/%v", accepted, err)
	}
	if got := rdb.XLen(ctx, events.StreamGatewayEvents).Val(); got != 2 {
		t.Fatalf("missing recovery transition %d", got)
	}
}

type ownerTestStream struct {
	grpc.ServerStream
	ctx  context.Context
	recv func() (*gatewayv1.TelemetryBatch, error)
	ack  *gatewayv1.TelemetryAck
}

func (s *ownerTestStream) Context() context.Context                       { return s.ctx }
func (s *ownerTestStream) Recv() (*gatewayv1.TelemetryBatch, error)       { return s.recv() }
func (s *ownerTestStream) SendAndClose(ack *gatewayv1.TelemetryAck) error { s.ack = ack; return nil }

func TestOwnerBoundSnapshotRejectsSupersededStreamsAndRedisFailure(t *testing.T) {
	var rdb *redis.Client
	if socket := os.Getenv("TENON_TEST_REDIS_SOCKET"); socket != "" {
		rdb = redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	} else if addr := os.Getenv("TENON_TEST_REDIS_ADDR"); addr != "" {
		rdb = redis.NewClient(&redis.Options{Addr: addr})
	} else {
		mr := miniredis.RunT(t)
		rdb = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	}
	defer rdb.Close()
	ctx := context.Background()
	node := "22222222-2222-2222-2222-222222222222"
	old, newOwner := streamOwner{"gw-old", "epoch-old", "secret-old"}, streamOwner{"gw-new", "epoch-new", "secret-new"}
	route := redisKeyRoutePrefix + node
	setRoute := func(o streamOwner) {
		t.Helper()
		if err := rdb.HSet(ctx, route, "gateway_id", o.gatewayID, "conn_epoch", o.connEpoch, "owner_token", o.ownerToken).Err(); err != nil {
			t.Fatal(err)
		}
	}
	setRoute(old)
	pubsub := rdb.Subscribe(ctx, RedisChannelLivePrefix+node)
	defer pubsub.Close()
	if _, err := pubsub.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	current := old
	resolved := 0
	in := NewIngestor(Options{Redis: rdb, ResolveOwner: func(context.Context) (string, string, string, error) {
		resolved++
		return current.gatewayID, current.connEpoch, current.ownerToken, nil
	}})
	makeBatch := func(seq uint64, cpu float64) *gatewayv1.TelemetryBatch {
		return &gatewayv1.TelemetryBatch{NodeUuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", BatchSeq: seq, SentAtMs: 1700000000000 + int64(seq), NodeUsages: []*gatewayv1.NodeUsageSample{{CpuUsage: cpu}}}
	}
	streamCtx := peer.NewContext(ctx, &peer.Peer{AuthInfo: pki.NodeAuthInfo{NodeUUID: node, ConnID: "old-conn"}})
	reads := 0
	stream := &ownerTestStream{ctx: streamCtx, recv: func() (*gatewayv1.TelemetryBatch, error) {
		reads++
		if reads == 1 {
			return makeBatch(1, 11), nil
		}
		// Simulate cross-gateway takeover between batches of the same stream.
		current = newOwner
		setRoute(newOwner)
		return makeBatch(2, 99), nil
	}}
	if err := in.PushTelemetry(stream); status.Code(err) != codes.FailedPrecondition || resolved != 1 || stream.ack != nil {
		t.Fatalf("old stream err=%v resolver=%d ack=%v", err, resolved, stream.ack)
	}
	if in.pendingRows != 1 {
		t.Fatalf("superseded stream history accepted: %d", in.pendingRows)
	}
	raw := rdb.Get(ctx, RedisKeyNodeUsagePrefix+node).Val()
	if !strings.Contains(raw, `"cpu_usage":11`) || strings.Contains(raw, "secret-old") {
		t.Fatalf("old stream overwrote snapshot: %s", raw)
	}
	proof := rdb.Get(ctx, RedisKeyNodeUsageGenerationPrefix+node).Val()
	if !strings.Contains(proof, `"conn_epoch":"epoch-old"`) || !strings.Contains(proof, fmt.Sprintf("%x", sha256.Sum256([]byte(old.ownerToken)))) || strings.Contains(proof, "secret-old") {
		t.Fatalf("bad proof: %s", proof)
	}
	var originalProof map[string]string
	if err := json.Unmarshal([]byte(proof), &originalProof); err != nil || originalProof["snapshot_sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) {
		t.Fatalf("proof does not bind exact snapshot bytes: %s, err=%v", proof, err)
	}
	if err := rdb.Get(ctx, RedisKeyNodeUsagePrefix+"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").Err(); err != redis.Nil {
		t.Fatalf("unverified UUID accepted: %v", err)
	}
	receiveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	msg, err := pubsub.ReceiveMessage(receiveCtx)
	if err != nil || !strings.Contains(msg.Payload, `"redis_only":true`) || strings.Contains(msg.Payload, "secret-old") {
		t.Fatalf("bad realtime envelope: %v %v", msg, err)
	}
	newCtx := context.WithValue(ctx, streamOwnerKey{}, newOwner)
	if accepted, err := in.processBatch(newCtx, node, makeBatch(3, 33)); accepted != 1 || err != nil {
		t.Fatalf("new owner rejected %d/%v", accepted, err)
	}
	oldCtx := context.WithValue(ctx, streamOwnerKey{}, old)
	if accepted, err := in.processBatch(oldCtx, node, makeBatch(4, 88)); accepted != 0 || status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("stale owner accepted %d/%v", accepted, err)
	}
	if got := rdb.Get(ctx, RedisKeyNodeUsagePrefix+node).Val(); !strings.Contains(got, `"cpu_usage":33`) {
		t.Fatalf("new snapshot clobbered: %s", got)
	}
	if got := rdb.Get(ctx, RedisKeyNodeUsageGenerationPrefix+node).Val(); !strings.Contains(got, `"conn_epoch":"epoch-new"`) {
		t.Fatalf("new generation missing %s", got)
	}
	if a, b := rdb.PTTL(ctx, RedisKeyNodeUsagePrefix+node).Val(), rdb.PTTL(ctx, RedisKeyNodeUsageGenerationPrefix+node).Val(); a <= 0 || b <= 0 || a-b > time.Second || b-a > time.Second {
		t.Fatalf("different expirations %s %s", a, b)
	}
	// During a rolling upgrade an old gateway can still overwrite only the
	// legacy snapshot key. A current route proof must not vouch for those bytes.
	freshRaw := rdb.Get(ctx, RedisKeyNodeUsagePrefix+node).Val()
	freshProof := rdb.Get(ctx, RedisKeyNodeUsageGenerationPrefix+node).Val()
	var boundProof map[string]string
	if err := json.Unmarshal([]byte(freshProof), &boundProof); err != nil || boundProof["snapshot_sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(freshRaw))) {
		t.Fatalf("new snapshot not bound: %s err=%v", freshProof, err)
	}
	if err := rdb.Set(ctx, RedisKeyNodeUsagePrefix+node, `{"cpu_usage":98}`, nodeUsageRedisTTL).Err(); err != nil {
		t.Fatal(err)
	}
	staleRaw := rdb.Get(ctx, RedisKeyNodeUsagePrefix+node).Val()
	if got := rdb.Get(ctx, RedisKeyNodeUsageGenerationPrefix+node).Val(); got != freshProof {
		t.Fatal("legacy write unexpectedly changed proof")
	}
	if boundProof["snapshot_sha256"] == fmt.Sprintf("%x", sha256.Sum256([]byte(staleRaw))) {
		t.Fatal("current proof vouches for a legacy raw-key overwrite")
	}
	if err := rdb.Del(ctx, route).Err(); err != nil {
		t.Fatal(err)
	}
	if accepted, err := in.processBatch(newCtx, node, makeBatch(5, 77)); accepted != 0 || status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("missing route accepted %d/%v", accepted, err)
	}
	if err := rdb.Close(); err != nil {
		t.Fatal(err)
	}
	if accepted, err := in.processBatch(newCtx, node, makeBatch(6, 66)); accepted != 0 || status.Code(err) != codes.Unavailable {
		t.Fatalf("Redis error accepted %d/%v", accepted, err)
	}
	if in.pendingRows != 2 {
		t.Fatalf("stale or failed owner admitted history: %d", in.pendingRows)
	}
}

func mixedHistoryBatch(seq uint64) *gatewayv1.TelemetryBatch {
	return &gatewayv1.TelemetryBatch{
		BatchSeq: seq, SentAtMs: 1700000000000 + int64(seq),
		NodeUsages:           []*gatewayv1.NodeUsageSample{{CpuUsage: 25, MemoryTotal: 2000, MemoryUsed: 1000}},
		CpuCores:             []*gatewayv1.CpuCoreSample{{CoreIndex: 0, Usage: 25}},
		Networks:             []*gatewayv1.NetworkSample{{PortName: "_all", BytesSent: 500, BytesRecv: 600}},
		Accelerators:         []*gatewayv1.AcceleratorSample{{AcceleratorId: "gpu-0", AcceleratorType: "GPU", Vendor: "nvidia", Name: "L40S", HasUsage: true, Usage: 77}},
		AcceleratorProcesses: []*gatewayv1.AcceleratorProcessSample{{AcceleratorId: "gpu-0", Pid: 4321, ProcessStartTimeNs: 987654321, HasGpuMemUsedBytes: true, GpuMemUsedBytes: 4096}},
		DiskHealths:          []*gatewayv1.DiskHealthSample{{DeviceFingerprint: "fp-nvme0", HasTemperatureC: true, TemperatureC: 39}},
		PluginMetrics:        []*gatewayv1.PluginMetricSample{{PluginId: "demo", ProjectId: "p1", Stream: "metrics", EntityId: "e1", MetricName: "loss", Sequence: int64(seq), NumericValue: 0.5, Source: "agent"}},
	}
}

func TestConfiguredFallbackDropsHistoryOnlyAndRecovers(t *testing.T) {
	var rdb *redis.Client
	if addr := os.Getenv("TENON_TEST_REDIS_ADDR"); addr != "" {
		rdb = redis.NewClient(&redis.Options{Addr: addr})
	} else {
		mr := miniredis.RunT(t)
		rdb = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	}
	defer rdb.Close()
	ctx := context.Background()
	node := "11111111-1111-1111-1111-111111111111"
	if rdb.Exists(ctx, events.StreamTelemetryFallback, RedisKeyTDengineDegraded).Val() != 0 {
		t.Fatal("test requires fresh isolated Redis")
	}
	calls := 0
	var failed bool = true
	var sql []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if failed {
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 11, "desc": "Unable to establish connection"})
			return
		}
		body, _ := io.ReadAll(r.Body)
		sql = append(sql, string(body))
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0})
	}))
	defer srv.Close()
	in := NewIngestor(Options{TDengineURL: srv.URL, Redis: rdb, Events: events.NewPublisher(rdb, "gw")})
	flushBatch := func(target *Ingestor, seq uint64) {
		t.Helper()
		if accepted := target.ProcessBatch(ctx, node, mixedHistoryBatch(seq)); accepted != 7 {
			t.Fatalf("admission %d", accepted)
		}
		if err := target.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if target.pendingRows != 0 || target.pendingBytes != 0 {
			t.Fatal("history accounting not released")
		}
	}
	flushBatch(in, 1)
	if calls != 1 || rdb.Get(ctx, RedisKeyTDengineDegraded).Val() != "1" {
		t.Fatal("connection failure not detected")
	}
	markers := func(expected int64, drop uint64) {
		t.Helper()
		items, err := rdb.XRange(ctx, events.StreamTelemetryFallback, "-", "+").Result()
		if err != nil || int64(len(items)) != expected {
			t.Fatalf("fallback count %d/%d err=%v", len(items), expected, err)
		}
		for _, item := range items {
			if item.Values["table"] != "st_plugin_metric" || !strings.Contains(item.Values["payload"].(string), `"plugin_id":"demo"`) {
				t.Fatalf("history or invalid plugin in stream %v", item.Values)
			}
		}
		counts := in.HistoryDropCounts()
		if len(counts) != 6 {
			t.Fatalf("missing count families %v", counts)
		}
		for _, family := range historicalFamilies {
			if counts[family] != drop {
				t.Fatalf("count %s %d!=%d", family, counts[family], drop)
			}
		}
	}
	markers(1, 1)
	flushBatch(in, 2)
	if calls != 1 {
		t.Fatal("degraded marker did not avoid TDengine")
	}
	markers(2, 2)
	if got := rdb.Get(ctx, RedisKeyNodeUsagePrefix+node).Val(); !strings.Contains(got, `"cpu_usage":25`) {
		t.Fatalf("realtime snapshot affected %s", got)
	}
	if err := rdb.Del(ctx, RedisKeyTDengineDegraded).Err(); err != nil {
		t.Fatal(err)
	}
	failed = false
	flushBatch(in, 3)
	if calls <= 1 || len(sql) == 0 || !strings.Contains(sql[len(sql)-1], "INSERT INTO") {
		t.Fatal("recovery did not resume TDengine")
	}
	markers(2, 2)
	unconfigured := NewIngestor(Options{Redis: rdb, Events: events.NewPublisher(rdb, "gw")})
	flushBatch(unconfigured, 4)
	if len(unconfigured.HistoryDropCounts()) != 0 {
		t.Fatal("unconfigured history discarded")
	}
	entries, err := rdb.XRange(ctx, events.StreamTelemetryFallback, "-", "+").Result()
	if err != nil || len(entries) != 9 {
		t.Fatalf("unconfigured fallback entries %d %v", len(entries), err)
	}
	tables := map[string]bool{}
	for _, item := range entries[2:] {
		tables[item.Values["table"].(string)] = true
	}
	if len(tables) != 7 {
		t.Fatalf("unconfigured fallback missing tables %v", tables)
	}
}

func TestConfiguredFallbackPartialCommitCountsOnlyUnwrittenHistory(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		code := 0
		if calls > 1 {
			code = 11
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "desc": "Unable to establish connection"})
	}))
	defer srv.Close()
	in := NewIngestor(Options{TDengineURL: srv.URL, Redis: rdb, Events: events.NewPublisher(rdb, "gw")})
	in.initialized = true
	rows := make([]tdRow, maxSQLChunkRows+2)
	for i := 0; i < maxSQLChunkRows; i++ {
		rows[i] = tdRow{table: "st_node_usage", nodeUUID: "node", sqlPart: "sample", fallback: i}
	}
	rows[maxSQLChunkRows] = tdRow{table: "st_node_cpu_core", nodeUUID: "node", sqlPart: "sample", fallback: 1}
	rows[maxSQLChunkRows+1] = tdRow{table: "st_plugin_metric", nodeUUID: "node", sqlPart: "sample", fallback: 2}
	ctx := context.Background()
	if !in.enqueueRows(rows) || in.Flush(ctx) != nil {
		t.Fatal("failure processing partial")
	}
	counts := in.HistoryDropCounts()
	if len(counts) != 1 || counts["cpu_core"] != 1 || calls != 2 {
		t.Fatalf("partial write counted committed data: %v calls %d", counts, calls)
	}
	items := rdb.XRange(ctx, events.StreamTelemetryFallback, "-", "+").Val()
	if len(items) != 1 || items[0].Values["table"] != "st_plugin_metric" || !strings.Contains(items[0].Values["payload"].(string), `"rows":[2]`) {
		t.Fatalf("wrong fallback: %v", items)
	}
	if in.pendingRows != 0 || in.pendingBytes != 0 {
		t.Fatal("budget not released")
	}
}

func TestConfiguredFallbackRetriesPluginButNotDisposableHistory(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	ctx := context.Background()
	if err := rdb.Set(ctx, RedisKeyTDengineDegraded, "1", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	in := NewIngestor(Options{TDengineURL: "http://configured.invalid", Redis: rdb})
	if accepted := in.ProcessBatch(ctx, "11111111-1111-1111-1111-111111111111", mixedHistoryBatch(1)); accepted != 7 {
		t.Fatalf("bad admission: %d", accepted)
	}
	for i := 0; i < 2; i++ {
		if err := in.Flush(ctx); err == nil {
			t.Fatal("plugin fallback error was hidden")
		}
		if in.pendingRows != 1 || len(in.buffer) != 1 || in.buffer[0].table != "st_plugin_metric" || in.buffer[0].retries != i+1 {
			t.Fatalf("wrong retry: %v", in.buffer)
		}
	}
	for family, count := range in.HistoryDropCounts() {
		if count != 1 {
			t.Fatalf("history retry duplicated counter %s=%d", family, count)
		}
	}
	in.opts.Events = events.NewPublisher(rdb, "gw")
	if err := in.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	items := rdb.XRange(ctx, events.StreamTelemetryFallback, "-", "+").Val()
	if len(items) != 1 || items[0].Values["table"] != "st_plugin_metric" || in.pendingRows != 0 || in.pendingBytes != 0 {
		t.Fatalf("plugin fallback not recovered %v", items)
	}
}
