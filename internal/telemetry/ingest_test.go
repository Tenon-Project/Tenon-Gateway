package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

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
	})
	if err := in.Flush(context.Background()); err != nil {
		t.Fatalf("Flush fallback failed: %v", err)
	}

	deg, err := rdb.Get(context.Background(), RedisKeyTDengineDegraded).Result()
	if err != nil || deg != "1" {
		t.Fatalf("expected tdengine_degraded=1 in Redis, got %q err=%v", deg, err)
	}

	fb, err := rdb.XRange(context.Background(), events.StreamTelemetryFallback, "-", "+").Result()
	if err != nil || len(fb) == 0 {
		t.Fatalf("expected entries in %s, got %d err=%v", events.StreamTelemetryFallback, len(fb), err)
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
