// Package telemetry 节点遥测摄入与实时分发。
//
// 接收节点经 mTLS 客户端流上报的遥测批次：逐样本校验后构造 TDengine 七表
// 写入行，按 BatchSize / FlushInterval 微批写入；TDengine 未配置或连接失败
// 时标记降级（Redis tdengine_degraded，TTL DegradedTTL），数据经事件发布落
// 主库降级表。实时快照经 Redis 线性化点核验归属后写入最新值缓存，并经
// LiveHub 与 sm:gw:live:* 频道广播给 Panel；同时驱动节点告警的边沿触发
// 状态机（连续越限计数 + 延迟窗口）。
package telemetry

import (
	"container/list"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"tenon/gateway/internal/events"
	"tenon/gateway/internal/pki"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
)

// Redis 键与批量写入参数：NodeUsageData_ 为与 Panel 侧共享的历史前缀，
// sm:gw:* 为网关自有命名空间（归属路由 / 跨网关实时频道 / 快照代际证明），
// tdengine_degraded 为 TDengine 降级标记，sm:node:alarm_rule 为节点告警规则。
const (
	RedisKeyNodeUsagePrefix           = "NodeUsageData_"
	RedisKeyNodeUsageGenerationPrefix = "sm:gw:usage-generation:"
	redisKeyRoutePrefix               = "sm:gw:route:"
	RedisKeyTDengineDegraded          = "tdengine_degraded"
	RedisKeyAlarmRulePrefix           = "sm:node:alarm_rule:"
	RedisChannelLivePrefix            = "sm:gw:live:"

	nodeUsageRedisTTL = 300 * time.Second
	alarmRuleCacheTTL = 15 * time.Second
	maxSQLChunkRows   = 200
)

var (
	uuidRegex             = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	portNameRegex         = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,40}$`)
	pluginIdentifierRegex = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$`)
)

// 快照、代际证明与实时发布共享同一个 Redis 线性化点：脚本先核验路由记录中
// 的归属三元组（gateway_id / conn_epoch / owner_token），不符返回 0；快照
// 非空时原子完成最新值写入、代际证明发布与实时帧广播。
var ownedSnapshotScript = redis.NewScript(`
if redis.call('HGET', KEYS[1], 'gateway_id') ~= ARGV[1]
  or redis.call('HGET', KEYS[1], 'conn_epoch') ~= ARGV[2]
  or redis.call('HGET', KEYS[1], 'owner_token') ~= ARGV[3] then
 return 0
end
if ARGV[4] ~= '' then
 redis.call('SET', KEYS[2], ARGV[4], 'PX', ARGV[7])
 redis.call('SET', KEYS[3], ARGV[5], 'PX', ARGV[7])
 redis.call('PUBLISH', KEYS[4], ARGV[6])
end
return 1
`)

// streamOwnerKey 是归属绑定在 context 中的键。
type streamOwnerKey struct{}

// streamOwner 是遥测归属绑定（网关 ID、连接纪元、归属令牌），由 tunnel 在
// 流建立时解析；Redis 线性化点据此核验当前网关仍持有该节点的归属。
type streamOwner struct{ gatewayID, connEpoch, ownerToken string }

// LiveHub 向本地 /ws/node/live/<uuid>/ 订阅者投递实时用量快照帧。
type LiveHub struct {
	mu          sync.RWMutex
	subscribers map[string]map[chan []byte]struct{}
}

// NewLiveHub 创建节点实时遥测帧的内存发布订阅中心。
func NewLiveHub() *LiveHub {
	return &LiveHub{
		subscribers: make(map[string]map[chan []byte]struct{}),
	}
}

// Subscribe 为 nodeUUID 注册一个带缓冲（64 帧）的接收通道。
// 返回的 cancel 幂等：移除订阅、关闭通道并清理空集合，可重复调用。
func (h *LiveHub) Subscribe(nodeUUID string) (<-chan []byte, func()) {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	ch := make(chan []byte, 64)
	h.mu.Lock()
	set := h.subscribers[norm]
	if set == nil {
		set = make(map[chan []byte]struct{})
		h.subscribers[norm] = set
	}
	set[ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if cur := h.subscribers[norm]; cur != nil {
				delete(cur, ch)
				if len(cur) == 0 {
					delete(h.subscribers, norm)
				}
			}
			close(ch)
			h.mu.Unlock()
		})
	}
	return ch, cancel
}

// Publish 将 payload 非阻塞地发送给 nodeUUID 的全部本地订阅者；
// 订阅者缓冲已满时直接丢弃该帧（实时帧允许丢失，不阻塞摄入路径）。
func (h *LiveHub) Publish(nodeUUID string, payload []byte) {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	h.mu.RLock()
	set := h.subscribers[norm]
	if len(set) == 0 {
		h.mu.RUnlock()
		return
	}
	for ch := range set {
		select {
		case ch <- payload:
		default:
		}
	}
	h.mu.RUnlock()
}

// PublishEventFrame 将 {"action": action, "data": data} 组帧后：先投递给本地
// /ws/node/live/<node_uuid>/ 订阅者；rdb 非 nil 时再封装跨网关信封（含来源
// 网关 ID）发布到 sm:gw:live:<node_uuid>，供其他网关的 wsbridge 转发。
func (h *LiveHub) PublishEventFrame(ctx context.Context, rdb redis.Cmdable, gatewayID, nodeUUID, action string, data any) {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	if norm == "" || action == "" {
		return
	}
	frameBytes, err := json.Marshal(map[string]any{
		"action": action,
		"data":   data,
	})
	if err != nil {
		return
	}
	if h != nil {
		h.Publish(norm, frameBytes)
	}
	if rdb != nil {
		envelope, err := json.Marshal(map[string]any{
			"origin_gateway_id": gatewayID,
			"frame":             json.RawMessage(frameBytes),
		})
		if err == nil {
			_ = rdb.Publish(ctx, RedisChannelLivePrefix+norm, envelope).Err()
		}
	}
}

// PublishPresence 向本地与跨网关实时订阅者推送 node:online / node:offline
// 帧（节点上下线由 tunnel 的 presence 回调触发）。
func (h *LiveHub) PublishPresence(ctx context.Context, rdb redis.Cmdable, gatewayID, nodeUUID string, online bool) {
	action := "node:offline"
	if online {
		action = "node:online"
	}
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	h.PublishEventFrame(ctx, rdb, gatewayID, norm, action, map[string]any{
		"node_uuid":   norm,
		"node_online": online,
	})
}

// Options 配置遥测 Ingestor。TDengineURL 留空即不启用 TDengine（数据固定
// 走降级路径）；BatchSize / FlushInterval 控制微批节奏；DegradedTTL 是降级
// 标记的存活时间；ResolveOwner 经 tunnel 解析当前流的遥测归属（网关 ID、
// 连接纪元、归属令牌），缺失时实时快照无法经线性化点发布。
type Options struct {
	GatewayID        string
	TDengineURL      string
	TDengineUser     string
	TDenginePassword string
	TDengineDB       string
	TDengineKeepDays int
	BatchSize        int
	FlushInterval    time.Duration
	DegradedTTL      time.Duration
	Redis            redis.Cmdable
	Events           *events.Publisher
	LiveHub          *LiveHub
	HTTPClient       *http.Client
	ResolveOwner     func(context.Context) (gatewayID, connEpoch, ownerToken string, err error)
}

const (
	maxPendingRows             = 50000
	maxPendingBytes            = 64 << 20
	maxRejectedRealtimeBatches = 4096
	rejectedRealtimeTTL        = 5 * time.Minute
)

// realtimeBatchKey 是实时批次的去重标识（节点 + 批次序号 + 发送时刻）。
type realtimeBatchKey struct {
	nodeUUID string
	seq      uint64
	sentAt   int64
}

// rejectedRealtimeBatch 是被历史缓冲拒绝的实时批次记录（含拒绝时刻，
// 用于 TTL 淘汰）。
type rejectedRealtimeBatch struct {
	key realtimeBatchKey
	at  time.Time
}

// tdRow 是待写入的一行遥测：sqlPart 为 TDengine 自动建子表的 INSERT 片段，
// fallback 为降级路径的原始行数据，bytes / retries 用于缓冲计量与重试计数。
type tdRow struct {
	bytes    int
	retries  int
	table    string
	nodeUUID string
	sqlPart  string
	fallback any
}

// Ingestor 实现 NodeTelemetryServiceServer：逐样本校验、Redis 最新值缓存、
// 实时推送、七表 TDengine 微批写入、降级回退与边沿触发告警。
type Ingestor struct {
	gatewayv1.UnimplementedNodeTelemetryServiceServer

	opts       Options
	httpClient *http.Client

	flushMu                   sync.Mutex
	pendingRows, pendingBytes int
	bufMu                     sync.Mutex
	buffer                    []tdRow

	initMu      sync.Mutex
	initialized bool

	realtimeStripes [256]sync.Mutex
	realtimeMu      sync.Mutex
	recentRejected  map[realtimeBatchKey]*list.Element
	rejectedOrder   list.List

	alarmMu     sync.Mutex
	alarmStates map[string]*nodeAlarmState
	ruleCache   map[string]cachedAlarmRule

	historyDrops       [6]atomic.Uint64
	historyDropLastLog time.Time // guarded by flushMu

	totalBatches atomic.Uint64
	flushSignal  chan struct{}
}

// NewIngestor 构造遥测 Ingestor；零值选项回落生产默认（批 500 行、
// 1s 刷写间隔、300s 降级 TTL、tenon 库、180 天保留、10s HTTP 超时）。
func NewIngestor(opts Options) *Ingestor {
	if opts.BatchSize <= 0 {
		opts.BatchSize = 500
	}
	opts.BatchSize = min(opts.BatchSize, maxPendingRows)
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = time.Second
	}
	if opts.DegradedTTL <= 0 {
		opts.DegradedTTL = 300 * time.Second
	}
	if opts.TDengineDB == "" {
		opts.TDengineDB = "tenon"
	}
	if opts.TDengineKeepDays <= 0 {
		opts.TDengineKeepDays = 180
	}
	if opts.TDengineUser == "" {
		opts.TDengineUser = "root"
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &Ingestor{
		opts:           opts,
		httpClient:     hc,
		buffer:         make([]tdRow, 0, opts.BatchSize),
		alarmStates:    make(map[string]*nodeAlarmState),
		recentRejected: make(map[realtimeBatchKey]*list.Element),
		ruleCache:      make(map[string]cachedAlarmRule),
		flushSignal:    make(chan struct{}, 1),
	}
}

// TotalBatches 返回进程累计处理的遥测批次数。
func (in *Ingestor) TotalBatches() uint64 {
	return in.totalBatches.Load()
}

// Start 运行后台微批刷写循环直至 ctx 取消；退出前在独立 5s 预算内最多
// 重试 4 次做最终刷写，尽量不丢已接收数据。
func (in *Ingestor) Start(ctx context.Context) {
	ticker := time.NewTicker(in.opts.FlushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			for attempt := 0; attempt < 4 && flushCtx.Err() == nil; attempt++ {
				if in.Flush(flushCtx) == nil {
					break
				}
			}
			cancel()
			return
		case <-ticker.C:
			_ = in.Flush(ctx)
		case <-in.flushSignal:
			_ = in.Flush(ctx)
		}
	}
}

// PushTelemetry 处理客户端流 RPC NodeTelemetryService.PushTelemetry：
// 要求已验证的节点 SPIFFE 证书与完整归属绑定（ResolveOwner），逐批校验
// 入库；流正常结束时回执最后被接受的批次序号与样本总数。
func (in *Ingestor) PushTelemetry(stream grpc.ClientStreamingServer[gatewayv1.TelemetryBatch, gatewayv1.TelemetryAck]) error {
	nodeUUID, ok := pki.NodeUUIDFromContext(stream.Context())
	if !ok {
		return status.Error(codes.Unauthenticated, "missing verified client SPIFFE certificate")
	}

	if in.opts.ResolveOwner == nil {
		return status.Error(codes.FailedPrecondition, "telemetry owner binding unavailable")
	}
	gatewayID, connEpoch, ownerToken, err := in.opts.ResolveOwner(stream.Context())
	if err != nil {
		return err
	}
	if gatewayID == "" || connEpoch == "" || ownerToken == "" {
		return status.Error(codes.FailedPrecondition, "telemetry owner binding incomplete")
	}
	ctx := context.WithValue(stream.Context(), streamOwnerKey{}, streamOwner{gatewayID, connEpoch, ownerToken})
	var lastSeq uint64
	var acceptedTotal uint64

	for {
		batch, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&gatewayv1.TelemetryAck{
				Ok:              true,
				LastAcceptedSeq: lastSeq,
				AcceptedSamples: acceptedTotal,
				Message:         "ok",
			})
		}
		if err != nil {
			return err
		}
		if batch == nil {
			continue
		}
		accepted, err := in.processBatch(ctx, nodeUUID, batch)
		if err != nil {
			return err
		}
		if accepted > 0 {
			lastSeq = batch.BatchSeq
			acceptedTotal += accepted
		}
	}
}

// ProcessBatch 校验并摄入单个 TelemetryBatch（nodeUUID 须为已验证值），
// 返回被接受的合法样本数；供内部 RPC 与测试直接调用。
func (in *Ingestor) ProcessBatch(ctx context.Context, verifiedNodeUUID string, batch *gatewayv1.TelemetryBatch) uint64 {
	count, _ := in.processBatch(ctx, verifiedNodeUUID, batch)
	return count
}

func (in *Ingestor) processBatch(ctx context.Context, verifiedNodeUUID string, batch *gatewayv1.TelemetryBatch) (uint64, error) {
	if batch == nil || !uuidRegex.MatchString(verifiedNodeUUID) {
		return 0, nil
	}
	nodeUUID := strings.ToLower(verifiedNodeUUID)
	in.totalBatches.Add(1)

	defaultTs := batch.SentAtMs
	if defaultTs <= 0 {
		defaultTs = time.Now().UnixMilli()
	}

	var accepted uint64
	var rows []tdRow

	var latestUsage *gatewayv1.NodeUsageSample
	validCores := make([]*gatewayv1.CpuCoreSample, 0, len(batch.CpuCores))
	validNets := make([]*gatewayv1.NetworkSample, 0, len(batch.Networks))
	validAccs := make([]*gatewayv1.AcceleratorSample, 0, len(batch.Accelerators))

	// 1. st_node_usage
	for _, sample := range batch.NodeUsages {
		if !validateNodeUsageSample(sample) {
			continue
		}
		ts := resolveTs(sample.TsMs, defaultTs)
		rows = append(rows, buildNodeUsageRow(nodeUUID, ts, sample))
		latestUsage = sample
		accepted++
	}

	// 2. st_node_cpu_core
	for _, sample := range batch.CpuCores {
		if !validateCpuCoreSample(sample) {
			continue
		}
		ts := resolveTs(sample.TsMs, defaultTs)
		rows = append(rows, buildCpuCoreRow(nodeUUID, ts, sample))
		validCores = append(validCores, sample)
		accepted++
	}

	// 3. st_node_network
	for _, sample := range batch.Networks {
		if !validateNetworkSample(sample) {
			continue
		}
		ts := resolveTs(sample.TsMs, defaultTs)
		rows = append(rows, buildNetworkRow(nodeUUID, ts, sample))
		validNets = append(validNets, sample)
		accepted++
	}

	// 4. st_node_accelerator
	for _, sample := range batch.Accelerators {
		if !validateAcceleratorSample(sample) {
			continue
		}
		ts := resolveTs(sample.TsMs, defaultTs)
		rows = append(rows, buildAcceleratorRow(nodeUUID, ts, sample))
		validAccs = append(validAccs, sample)
		accepted++
	}

	// 5. st_node_accelerator_process
	for _, sample := range batch.AcceleratorProcesses {
		if !validateAcceleratorProcessSample(sample, defaultTs) {
			continue
		}
		ts := resolveTs(sample.TsMs, defaultTs)
		rows = append(rows, buildAcceleratorProcessRow(nodeUUID, ts, sample))
		accepted++
	}

	// 6. st_node_disk_health
	for _, sample := range batch.DiskHealths {
		if !validateDiskHealthSample(sample) {
			continue
		}
		ts := resolveTs(sample.TsMs, defaultTs)
		rows = append(rows, buildDiskHealthRow(nodeUUID, ts, sample))
		accepted++
	}

	// 7. st_plugin_metric
	for _, sample := range batch.PluginMetrics {
		if !validatePluginMetricSample(sample) {
			continue
		}
		ts := resolveTs(sample.TsMs, defaultTs)
		rows = append(rows, buildPluginMetricRow(nodeUUID, ts, sample))
		accepted++
	}

	// 按节点哈希分条带加锁：同一节点的实时状态迁移与重试计量在本网关上串行化
	stripe := sha1.Sum([]byte(nodeUUID))
	in.realtimeStripes[stripe[0]].Lock()
	defer in.realtimeStripes[stripe[0]].Unlock()
	realtime := (latestUsage != nil || len(validNets) > 0) && in.claimRealtimeBatch(nodeUUID, batch, false)
	var snapshot map[string]any
	if realtime && latestUsage != nil {
		snapshot = buildUsageSnapshot(latestUsage, validCores, validNets, validAccs)
	}
	owner, bound := ctx.Value(streamOwnerKey{}).(streamOwner)
	if bound {
		if err := in.publishOwnedUsage(ctx, nodeUUID, owner, snapshot); err != nil {
			return 0, err
		}
	} else if in.opts.ResolveOwner != nil {
		return 0, status.Error(codes.FailedPrecondition, "telemetry owner binding unavailable")
	} else if snapshot != nil {
		in.publishUsageSnapshot(ctx, nodeUUID, snapshot)
	}
	historyRejected := len(rows) > 0 && !in.enqueueRows(rows)
	if historyRejected && realtime {
		in.claimRealtimeBatch(nodeUUID, batch, true)
	}
	if realtime {
		in.evaluateAlarms(ctx, nodeUUID, latestUsage, validNets)
	}
	if historyRejected {
		return 0, status.Error(codes.ResourceExhausted, "telemetry buffer full")
	}
	return accepted, nil
}

// claimRealtimeBatch 判定本批次是否参与实时迁移与告警评估。历史缓冲拒绝
// 的批次不得把同一测量重复计为连续越限，故仅记录最近被拒批次标识（TTL
// 5 分钟、上限 4096 条）；健康遥测不产生重放缓存开销。
func (in *Ingestor) claimRealtimeBatch(nodeUUID string, batch *gatewayv1.TelemetryBatch, historyRejected bool) bool {
	if batch.BatchSeq == 0 || batch.SentAtMs <= 0 {
		return true
	}
	key := realtimeBatchKey{nodeUUID, batch.BatchSeq, batch.SentAtMs}
	now := time.Now()
	in.realtimeMu.Lock()
	defer in.realtimeMu.Unlock()
	for e := in.rejectedOrder.Front(); e != nil; e = in.rejectedOrder.Front() {
		v := e.Value.(rejectedRealtimeBatch)
		if now.Sub(v.at) < rejectedRealtimeTTL {
			break
		}
		delete(in.recentRejected, v.key)
		in.rejectedOrder.Remove(e)
	}
	if _, exists := in.recentRejected[key]; exists {
		return false
	}
	if historyRejected {
		if in.rejectedOrder.Len() >= maxRejectedRealtimeBatches {
			e := in.rejectedOrder.Front()
			delete(in.recentRejected, e.Value.(rejectedRealtimeBatch).key)
			in.rejectedOrder.Remove(e)
		}
		in.recentRejected[key] = in.rejectedOrder.PushBack(rejectedRealtimeBatch{key, now})
	}
	return true
}

// enqueueRows 将行追加进待写缓冲；超过行数（50000）或字节（64MiB）上限
// 时拒绝并返回 false，由调用方以 ResourceExhausted 反馈节点。缓冲达到
// BatchSize 时向 flushSignal 发信号（非阻塞）提前触发刷写。
func (in *Ingestor) enqueueRows(rows []tdRow) bool {
	in.bufMu.Lock()
	full := in.pendingRows+len(rows) > maxPendingRows || in.pendingBytes >= maxPendingBytes
	in.bufMu.Unlock()
	if full {
		return false
	}
	size := 0
	for i, row := range rows {
		data, err := json.Marshal(row.fallback)
		if err != nil {
			return false
		}
		rows[i].fallback = json.RawMessage(data)
		rows[i].bytes = len(data) + len(row.sqlPart) + len(row.table) + len(row.nodeUUID)
		size += rows[i].bytes
		if size > maxPendingBytes {
			return false
		}
	}
	shouldSignal := false
	in.bufMu.Lock()
	if in.pendingRows+len(rows) > maxPendingRows || in.pendingBytes+size > maxPendingBytes {
		in.bufMu.Unlock()
		return false
	}
	in.pendingRows += len(rows)
	in.pendingBytes += size
	in.buffer = append(in.buffer, rows...)
	if len(in.buffer) >= in.opts.BatchSize {
		shouldSignal = true
	}
	in.bufMu.Unlock()

	if shouldSignal {
		select {
		case in.flushSignal <- struct{}{}:
		default:
		}
	}
	return true
}

// historicalFamilies 是宿主配置模式下的六个历史遥测族（降级丢弃计数口径）。
var historicalFamilies = [...]string{"node_usage", "cpu_core", "network", "accelerator", "accelerator_process", "disk_health"}

// historyFamilyIndex 返回超级表名对应的历史族下标；非历史族返回 -1。
func historyFamilyIndex(table string) int {
	switch table {
	case "st_node_usage":
		return 0
	case "st_node_cpu_core":
		return 1
	case "st_node_network":
		return 2
	case "st_node_accelerator":
		return 3
	case "st_node_accelerator_process":
		return 4
	case "st_node_disk_health":
		return 5
	default:
		return -1
	}
}

// HistoryDropCounts 返回进程生命周期内被有意丢弃的节点历史行数（按族）。
// 插件指标与未配置模式回退不计入。
func (in *Ingestor) HistoryDropCounts() map[string]uint64 {
	counts := make(map[string]uint64)
	for idx, family := range historicalFamilies {
		if count := in.historyDrops[idx].Load(); count > 0 {
			counts[family] = count
		}
	}
	return counts
}

// discardUnavailableHistory 在 flushMu 下运行，对齐宿主六个配置模式历史族：
// TDengine 不可用时丢弃并计数；插件指标、未知未来表与未配置模式的回退流
// 保持不变。丢弃日志按分钟节流。
func (in *Ingestor) discardUnavailableHistory(rows []tdRow) []tdRow {
	if len(rows) == 0 || strings.TrimSpace(in.opts.TDengineURL) == "" {
		return rows
	}
	remaining := rows[:0]
	var discarded [len(historicalFamilies)]uint64
	for _, row := range rows {
		if idx := historyFamilyIndex(row.table); idx >= 0 {
			discarded[idx]++
			continue
		}
		remaining = append(remaining, row)
	}
	anyDropped := false
	for idx, count := range discarded {
		if count != 0 {
			in.historyDrops[idx].Add(count)
			anyDropped = true
		}
	}
	now := time.Now()
	if anyDropped && (in.historyDropLastLog.IsZero() || now.Sub(in.historyDropLastLog) >= time.Minute) {
		in.historyDropLastLog = now
		slog.Warn("TDengine unavailable: node history discarded", "process_history_drop_counts", in.HistoryDropCounts())
	}
	return remaining
}

// Flush 排空缓冲行。配置模式下不可用的节点历史被计数丢弃；插件指标与
// 未配置模式保留回退。刷写失败且重试未满 3 次的行回填缓冲等待下一轮。
func (in *Ingestor) Flush(ctx context.Context) error {
	in.flushMu.Lock()
	defer in.flushMu.Unlock()
	in.bufMu.Lock()
	if len(in.buffer) == 0 {
		in.bufMu.Unlock()
		return nil
	}
	batch := in.buffer
	in.buffer = make([]tdRow, 0, in.opts.BatchSize)
	in.bufMu.Unlock()

	var fresh, fallback []tdRow
	for _, row := range batch {
		if row.retries > 0 {
			fallback = append(fallback, row)
		} else {
			fresh = append(fresh, row)
		}
	}
	if len(fresh) > 0 {
		if in.shouldUseFallback(ctx) {
			fallback = append(fallback, fresh...)
		} else if written, err := in.writeBatchToTDengine(ctx, fresh); err != nil {
			if isTDengineConnectionError(err) {
				in.markDegraded(ctx)
			}
			fallback = append(fallback, fresh[written:]...)
		}
	}
	fallback = in.discardUnavailableHistory(fallback)
	retry, err := in.writeFallback(ctx, fallback)
	in.bufMu.Lock()
	for _, row := range batch {
		in.pendingBytes -= row.bytes
	}
	in.pendingRows -= len(batch)
	dropped := 0
	for _, row := range retry {
		if row.retries >= 3 {
			dropped++
			continue
		}
		row.retries++
		in.buffer = append(in.buffer, row)
		in.pendingRows++
		in.pendingBytes += row.bytes
	}
	in.bufMu.Unlock()
	if err != nil {
		slog.Warn("telemetry fallback failed", "failed_rows", len(retry), "dropped_rows", dropped)
	}
	return err
}

// shouldUseFallback 判断当前是否走降级路径：TDengine 未配置（URL 空）恒
// 降级；已配置时以 Redis 降级标记为准（无 Redis 时不降级，避免误判）。
func (in *Ingestor) shouldUseFallback(ctx context.Context) bool {
	if strings.TrimSpace(in.opts.TDengineURL) == "" {
		return true
	}
	if in.opts.Redis == nil {
		return false
	}
	val, err := in.opts.Redis.Get(ctx, RedisKeyTDengineDegraded).Result()
	return err == nil && val != "" && val != "0" && !strings.EqualFold(val, "false")
}

// markDegraded 写入带 TTL 的降级标记；TTL 过期后下次刷写重新探测 TDengine。
func (in *Ingestor) markDegraded(ctx context.Context) {
	if in.opts.Redis == nil {
		return
	}
	_ = in.opts.Redis.Set(ctx, RedisKeyTDengineDegraded, "1", in.opts.DegradedTTL).Err()
}

// writeFallback 按表+节点分组（单组至多 500 行）经事件发布写入主库降级表；
// 发布失败的行作为 retry 返回，由 Flush 回填缓冲重试。
func (in *Ingestor) writeFallback(ctx context.Context, rows []tdRow) ([]tdRow, error) {
	type key struct{ table, node string }
	indices := make(map[key]int)
	var groups []events.FallbackGroup
	var members [][]tdRow
	for _, row := range rows {
		k := key{row.table, row.nodeUUID}
		i, ok := indices[k]
		if !ok || len(groups[i].Rows) >= 500 {
			i = len(groups)
			indices[k] = i
			groups = append(groups, events.FallbackGroup{Table: k.table, NodeUUID: k.node})
			members = append(members, nil)
		}
		groups[i].Rows = append(groups[i].Rows, row.fallback)
		members[i] = append(members[i], row)
	}
	var failed []tdRow
	var first error
	for i, err := range in.opts.Events.PublishFallbackGroups(ctx, groups) {
		if err != nil {
			if first == nil {
				first = err
			}
			failed = append(failed, members[i]...)
		}
	}
	return failed, first
}

// writeBatchToTDengine 按 maxSQLChunkRows（200 行）分段拼接自动建子表
// INSERT 并执行；返回成功写入的行数，未写入部分由调用方转入降级路径。
// schema 丢失类错误会复位初始化标记，下次写入前重建库表。
func (in *Ingestor) writeBatchToTDengine(ctx context.Context, rows []tdRow) (int, error) {
	if err := in.ensureInitialized(ctx); err != nil {
		return 0, err
	}
	for i := 0; i < len(rows); i += maxSQLChunkRows {
		end := i + maxSQLChunkRows
		if end > len(rows) {
			end = len(rows)
		}
		var sb strings.Builder
		sb.WriteString("INSERT INTO ")
		for idx, r := range rows[i:end] {
			if idx > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString(r.sqlPart)
		}
		if err := in.execTDengineSQL(ctx, in.opts.TDengineDB, sb.String()); err != nil {
			if isSchemaLostError(err) {
				in.initMu.Lock()
				in.initialized = false
				in.initMu.Unlock()
			}
			return i, err
		}
	}
	return len(rows), nil
}

// ensureInitialized 幂等创建数据库（KEEP 保留期）与七张超级表；
// initialized 标记避免每批重复执行 DDL。
func (in *Ingestor) ensureInitialized(ctx context.Context) error {
	in.initMu.Lock()
	defer in.initMu.Unlock()
	if in.initialized {
		return nil
	}

	createDB := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS %s KEEP %dd BUFFER 96", in.opts.TDengineDB, in.opts.TDengineKeepDays)
	if err := in.execTDengineSQL(ctx, "", createDB); err != nil {
		return err
	}

	for _, ddl := range stableDDLs() {
		if err := in.execTDengineSQL(ctx, in.opts.TDengineDB, ddl); err != nil {
			return err
		}
	}

	in.initialized = true
	return nil
}

// tdRestResp 是 TDengine REST API 的统一响应包络（code 非 0 即业务错误）。
type tdRestResp struct {
	Code int    `json:"code"`
	Desc string `json:"desc"`
}

// tdConnectionErr 包装连接类错误（网络故障、5xx），是降级判定的依据。
type tdConnectionErr struct {
	err error
}

func (e *tdConnectionErr) Error() string { return e.err.Error() }
func (e *tdConnectionErr) Unwrap() error { return e.err }

// tdQueryErr 是 TDengine 返回的业务错误（HTTP 非 2xx 或响应 code 非 0）。
type tdQueryErr struct {
	code int
	desc string
}

func (e *tdQueryErr) Error() string {
	return fmt.Sprintf("tdengine error code=%d desc=%s", e.code, e.desc)
}

// isTDengineConnectionError 识别连接类错误（连接失败、拒绝、重置、超时、
// 网络不可达、code 11），命中即触发降级标记。
func isTDengineConnectionError(err error) bool {
	var connErr *tdConnectionErr
	if errors.As(err, &connErr) {
		return true
	}
	var qErr *tdQueryErr
	if errors.As(err, &qErr) {
		if qErr.code == 11 {
			return true
		}
		lower := strings.ToLower(qErr.desc)
		for _, hint := range []string{
			"unable to establish connection",
			"connection refused",
			"connection reset",
			"connection timed out",
			"network is unreachable",
		} {
			if strings.Contains(lower, hint) {
				return true
			}
		}
	}
	return false
}

// isSchemaLostError 识别库缺失/建库中类错误，触发重新初始化。
func isSchemaLostError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, hint := range []string{
		"db is not specified",
		"database not specified",
		"database does not exist",
		"database in creating status",
	} {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

// execTDengineSQL 经 REST API（/rest/sql）执行 SQL：5xx 归为连接错误，
// 非 2xx 或响应 code 非 0 归为查询错误；响应体限读 1MiB。
func (in *Ingestor) execTDengineSQL(ctx context.Context, db, sqlStmt string) error {
	endpoint := strings.TrimRight(in.opts.TDengineURL, "/") + "/rest/sql"
	if db != "" {
		endpoint += "/" + db
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(sqlStmt))
	if err != nil {
		return &tdConnectionErr{err: err}
	}
	creds := base64.StdEncoding.EncodeToString([]byte(in.opts.TDengineUser + ":" + in.opts.TDenginePassword))
	req.Header.Set("Authorization", "Basic "+creds)
	req.Header.Set("Content-Type", "text/plain")

	resp, err := in.httpClient.Do(req)
	if err != nil {
		return &tdConnectionErr{err: err}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return &tdConnectionErr{err: err}
	}
	if resp.StatusCode >= 500 {
		return &tdConnectionErr{err: fmt.Errorf("tdengine HTTP %d: %s", resp.StatusCode, string(body))}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &tdQueryErr{code: resp.StatusCode, desc: string(body)}
	}
	var parsed tdRestResp
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.Code != 0 {
		return &tdQueryErr{code: parsed.Code, desc: parsed.Desc}
	}
	return nil
}

// publishOwnedUsage 在 Redis 线性化点核验归属后原子写入最新值快照、代际
// 证明（含令牌与快照摘要）并广播实时帧；归属校验失败返回 FailedPrecondition，
// 要求节点重新握手。redis_only 信封保证新旧网关间同频道顺序。
func (in *Ingestor) publishOwnedUsage(ctx context.Context, nodeUUID string, owner streamOwner, snapshot map[string]any) error {
	if in.opts.Redis == nil {
		return status.Error(codes.Unavailable, "telemetry route directory unavailable")
	}
	var raw, proof, envelope []byte
	if snapshot != nil {
		var err error
		raw, err = json.Marshal(snapshot)
		if err != nil {
			return status.Error(codes.Internal, "marshal realtime snapshot")
		}
		digest := sha256.Sum256([]byte(owner.ownerToken))
		snapshotDigest := sha256.Sum256(raw)
		proof, _ = json.Marshal(map[string]string{
			"gateway_id":         owner.gatewayID,
			"conn_epoch":         owner.connEpoch,
			"owner_token_sha256": hex.EncodeToString(digest[:]),
			"snapshot_sha256":    hex.EncodeToString(snapshotDigest[:]),
		})
		frame, _ := json.Marshal(map[string]any{"action": "node:update_usage_data", "data": json.RawMessage(raw)})
		envelope, _ = json.Marshal(map[string]any{"origin_gateway_id": owner.gatewayID, "redis_only": true, "frame": json.RawMessage(frame)})
	}
	keys := []string{redisKeyRoutePrefix + nodeUUID, RedisKeyNodeUsagePrefix + nodeUUID, RedisKeyNodeUsageGenerationPrefix + nodeUUID, RedisChannelLivePrefix + nodeUUID}
	result, err := ownedSnapshotScript.Run(ctx, in.opts.Redis, keys, owner.gatewayID, owner.connEpoch, owner.ownerToken, string(raw), string(proof), string(envelope), nodeUsageRedisTTL.Milliseconds()).Int()
	if err != nil {
		return status.Error(codes.Unavailable, "telemetry route directory unavailable")
	}
	if result != 1 {
		return status.Error(codes.FailedPrecondition, "telemetry route ownership lost; re-handshake required")
	}
	return nil
}

// publishUsageSnapshot 是无归属绑定路径（内部 RPC / 测试）的快照发布：
// 写最新值缓存并经 LiveHub 广播。
func (in *Ingestor) publishUsageSnapshot(ctx context.Context, nodeUUID string, snapshot map[string]any) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return
	}
	if in.opts.Redis != nil {
		_ = in.opts.Redis.Set(ctx, RedisKeyNodeUsagePrefix+nodeUUID, raw, nodeUsageRedisTTL).Err()
	}
	in.opts.LiveHub.PublishEventFrame(ctx, in.opts.Redis, in.opts.GatewayID, nodeUUID, "node:update_usage_data", json.RawMessage(raw))
}

// buildUsageSnapshot 组装实时快照结构（CPU/内存/磁盘 IO/分区/网络/负载/
// 加速器），字段形状与 Panel 侧 node:update_usage_data 消费契约一致；
// 加速器可选字段仅在上报存在时出现。
func buildUsageSnapshot(
	u *gatewayv1.NodeUsageSample,
	cores []*gatewayv1.CpuCoreSample,
	nets []*gatewayv1.NetworkSample,
	accs []*gatewayv1.AcceleratorSample,
) map[string]any {
	cpuCoreMap := make(map[string]float64, len(cores))
	for _, c := range cores {
		cpuCoreMap[strconv.Itoa(int(c.CoreIndex))] = c.Usage
	}

	var memPct float64
	if u.MemoryTotal > 0 {
		memPct = math.Round((float64(u.MemoryUsed)/float64(u.MemoryTotal))*1000) / 10
	}

	partitions := make([]map[string]any, 0, len(u.DiskPartitions))
	for _, p := range u.DiskPartitions {
		if p == nil {
			continue
		}
		partitions = append(partitions, map[string]any{
			"device":      p.Device,
			"mount_point": p.MountPoint,
			"fs_type":     p.FsType,
			"total":       p.Total,
			"used":        p.Used,
			"free":        p.Free,
		})
	}

	netIO := make(map[string]map[string]uint64, len(nets))
	for _, n := range nets {
		netIO[n.PortName] = map[string]uint64{
			"bytes_sent": n.BytesSent,
			"bytes_recv": n.BytesRecv,
		}
	}

	accList := make([]map[string]any, 0, len(accs))
	for _, a := range accs {
		item := map[string]any{
			"id":     resolveAcceleratorID(a),
			"type":   a.AcceleratorType,
			"vendor": a.Vendor,
			"name":   a.Name,
			"index":  a.DeviceIndex,
		}
		if a.HasUsage {
			item["usage"] = a.Usage
		}
		if a.HasMemoryTotal || a.HasMemoryUsed || a.HasMemoryUsage {
			mem := map[string]any{}
			if a.HasMemoryTotal {
				mem["total"] = a.MemoryTotal
			}
			if a.HasMemoryUsed {
				mem["used"] = a.MemoryUsed
			}
			if a.HasMemoryUsage {
				mem["usage"] = a.MemoryUsage
			}
			item["memory"] = mem
		}
		if a.HasTemperature {
			item["temperature"] = a.Temperature
		}
		if a.HasPower {
			item["power"] = a.Power
		}
		accList = append(accList, item)
	}

	return map[string]any{
		"timestamp":   time.Now().UTC().Format(time.RFC3339Nano),
		"cpu_core":    cpuCoreMap,
		"cpu_usage":   u.CpuUsage,
		"memory":      u.MemoryUsed,
		"memory_used": memPct,
		"swap":        u.SwapUsed,
		"disk_io": map[string]uint64{
			"read":  u.DiskIoRead,
			"write": u.DiskIoWrite,
		},
		"disk_space": partitions,
		"network_io": netIO,
		"loadavg": map[string]float64{
			"one_minute":     u.Loadavg_1M,
			"five_minute":    u.Loadavg_5M,
			"fifteen_minute": u.Loadavg_15M,
		},
		"accelerators": accList,
	}
}

// --- 校验 ---

func isFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func validateNodeUsageSample(s *gatewayv1.NodeUsageSample) bool {
	if s == nil {
		return false
	}
	if !isFinite(s.CpuUsage) || s.CpuUsage < 0 || s.CpuUsage > 100 {
		return false
	}
	if !isFinite(s.Loadavg_1M) || s.Loadavg_1M < 0 ||
		!isFinite(s.Loadavg_5M) || s.Loadavg_5M < 0 ||
		!isFinite(s.Loadavg_15M) || s.Loadavg_15M < 0 {
		return false
	}
	return true
}

func validateCpuCoreSample(s *gatewayv1.CpuCoreSample) bool {
	if s == nil || s.CoreIndex < 0 {
		return false
	}
	return isFinite(s.Usage) && s.Usage >= 0 && s.Usage <= 100
}

func validateNetworkSample(s *gatewayv1.NetworkSample) bool {
	if s == nil {
		return false
	}
	return portNameRegex.MatchString(strings.TrimSpace(s.PortName))
}

func validateAcceleratorSample(s *gatewayv1.AcceleratorSample) bool {
	if s == nil {
		return false
	}
	if s.HasUsage && (!isFinite(s.Usage) || s.Usage < 0 || s.Usage > 100) {
		return false
	}
	if s.HasMemoryUsage && (!isFinite(s.MemoryUsage) || s.MemoryUsage < 0 || s.MemoryUsage > 100) {
		return false
	}
	if s.HasTemperature && !isFinite(s.Temperature) {
		return false
	}
	if s.HasPower && !isFinite(s.Power) {
		return false
	}
	return true
}

func validateAcceleratorProcessSample(s *gatewayv1.AcceleratorProcessSample, defaultTs int64) bool {
	if s == nil || strings.TrimSpace(s.AcceleratorId) == "" || s.Pid <= 0 || s.ProcessStartTimeNs <= 0 {
		return false
	}
	if resolveTs(s.TsMs, defaultTs) <= 0 {
		return false
	}
	if s.HasSmUtilPct && (!isFinite(s.SmUtilPct) || s.SmUtilPct < 0) {
		return false
	}
	if s.HasEncUtilPct && (!isFinite(s.EncUtilPct) || s.EncUtilPct < 0) {
		return false
	}
	if s.HasDecUtilPct && (!isFinite(s.DecUtilPct) || s.DecUtilPct < 0) {
		return false
	}
	return true
}

func validateDiskHealthSample(s *gatewayv1.DiskHealthSample) bool {
	return s != nil && strings.TrimSpace(s.DeviceFingerprint) != ""
}

func validatePluginMetricSample(s *gatewayv1.PluginMetricSample) bool {
	if s == nil {
		return false
	}
	if !pluginIdentifierRegex.MatchString(strings.TrimSpace(s.PluginId)) ||
		!pluginIdentifierRegex.MatchString(strings.TrimSpace(s.ProjectId)) ||
		!pluginIdentifierRegex.MatchString(strings.TrimSpace(s.Stream)) ||
		!pluginIdentifierRegex.MatchString(strings.TrimSpace(s.EntityId)) {
		return false
	}
	if !validPluginText(s.MetricName, 160) || !validPluginText(s.Source, 32) {
		return false
	}
	if s.Sequence < 0 || s.Partition < 0 || !isFinite(s.NumericValue) {
		return false
	}
	return true
}

// validPluginText 校验插件指标文本字段：非空、限长且不含 NUL/换行（防
// 注入与日志污染）。
func validPluginText(raw string, maxLen int) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxLen {
		return false
	}
	return !strings.ContainsAny(trimmed, "\x00\r\n")
}

// --- TDengine 七表 Schema 与 SQL 构造 ---

// stableDDLs 返回七张超级表的幂等 DDL（IF NOT EXISTS），与 Panel 侧
// tdengine schema 保持一致；进程级加速器进程表单独 KEEP 7d。
func stableDDLs() []string {
	return []string{
		"CREATE STABLE IF NOT EXISTS st_node_usage (ts TIMESTAMP, cpu_usage BIGINT, memory_used BIGINT, swap_used BIGINT, disk_io_read BIGINT, disk_io_write BIGINT, loadavg_1m DOUBLE, loadavg_5m DOUBLE, loadavg_15m DOUBLE) TAGS (node_uuid NCHAR(36))",
		"CREATE STABLE IF NOT EXISTS st_node_cpu_core (ts TIMESTAMP, usage DOUBLE) TAGS (node_uuid NCHAR(36), core_index INT)",
		"CREATE STABLE IF NOT EXISTS st_node_network (ts TIMESTAMP, bytes_sent BIGINT, bytes_recv BIGINT) TAGS (node_uuid NCHAR(36), port_name NCHAR(50))",
		"CREATE STABLE IF NOT EXISTS st_node_accelerator (ts TIMESTAMP, usage DOUBLE, memory_total BIGINT, memory_used BIGINT, memory_usage DOUBLE, temperature DOUBLE, power DOUBLE, device_index INT) TAGS (node_uuid NCHAR(36), accelerator_id NCHAR(80), accelerator_type NCHAR(20), vendor NCHAR(50), name NCHAR(120))",
		"CREATE STABLE IF NOT EXISTS st_node_accelerator_process (ts TIMESTAMP, gpu_mem_used_bytes BIGINT, sm_util_pct DOUBLE, enc_util_pct DOUBLE, dec_util_pct DOUBLE, job_id_hint NCHAR(128)) TAGS (node_uuid NCHAR(36), accelerator_id NCHAR(80), pid INT, container_id NCHAR(128), process_start_time_ns BIGINT) KEEP 7d",
		"CREATE STABLE IF NOT EXISTS st_node_disk_health (ts TIMESTAMP, temperature_c INT, wear_level_percent INT, power_on_hours BIGINT, reallocated_sectors BIGINT, status_code INT) TAGS (node_uuid NCHAR(36), device_fingerprint NCHAR(128)) KEEP 180d",
		"CREATE STABLE IF NOT EXISTS st_plugin_metric (ts TIMESTAMP, metric_name NCHAR(160), sequence BIGINT, numeric_value DOUBLE, source NCHAR(32), `partition` INT) TAGS (plugin_id NCHAR(100), project_id NCHAR(128), `stream` NCHAR(80), entity_id NCHAR(128))",
	}
}

// buildNodeUsageRow 等 build*Row 系列将样本转为 tdRow：sqlPart 为自动建
// 子表的 INSERT 片段（TAG 值经转义与列宽截断），fallback 为降级路径的行
// 数据（可选字段以 nullable* 置 nil）。
func buildNodeUsageRow(nodeUUID string, ts int64, s *gatewayv1.NodeUsageSample) tdRow {
	uuidSafe := strings.ReplaceAll(nodeUUID, "-", "_")
	subtable := "d_node_usage_" + uuidSafe
	cpuVal := int64(math.Round(s.CpuUsage))
	sqlPart := fmt.Sprintf(
		"%s USING st_node_usage TAGS ('%s') VALUES (%d, %d, %d, %d, %d, %d, %s, %s, %s)",
		subtable, escapeTD(truncate(nodeUUID, 36)),
		ts, cpuVal, s.MemoryUsed, s.SwapUsed, s.DiskIoRead, s.DiskIoWrite,
		fmtFloat(s.Loadavg_1M), fmtFloat(s.Loadavg_5M), fmtFloat(s.Loadavg_15M),
	)
	return tdRow{
		table:    "st_node_usage",
		nodeUUID: nodeUUID,
		sqlPart:  sqlPart,
		fallback: map[string]any{
			"ts": ts, "cpu_usage": cpuVal, "memory_used": s.MemoryUsed, "swap_used": s.SwapUsed,
			"disk_io_read": s.DiskIoRead, "disk_io_write": s.DiskIoWrite,
			"loadavg_1m": s.Loadavg_1M, "loadavg_5m": s.Loadavg_5M, "loadavg_15m": s.Loadavg_15M,
		},
	}
}

func buildCpuCoreRow(nodeUUID string, ts int64, s *gatewayv1.CpuCoreSample) tdRow {
	uuidSafe := strings.ReplaceAll(nodeUUID, "-", "_")
	subtable := fmt.Sprintf("d_node_cpu_core_%s_%d", uuidSafe, s.CoreIndex)
	sqlPart := fmt.Sprintf(
		"%s USING st_node_cpu_core TAGS ('%s', %d) VALUES (%d, %s)",
		subtable, escapeTD(truncate(nodeUUID, 36)), s.CoreIndex, ts, fmtFloat(s.Usage),
	)
	return tdRow{
		table:    "st_node_cpu_core",
		nodeUUID: nodeUUID,
		sqlPart:  sqlPart,
		fallback: map[string]any{"ts": ts, "core_index": s.CoreIndex, "usage": s.Usage},
	}
}

func buildNetworkRow(nodeUUID string, ts int64, s *gatewayv1.NetworkSample) tdRow {
	portName := strings.TrimSpace(s.PortName)
	subtable := networkSubtableName(nodeUUID, portName)
	sqlPart := fmt.Sprintf(
		"%s USING st_node_network TAGS ('%s', '%s') VALUES (%d, %d, %d)",
		subtable, escapeTD(truncate(nodeUUID, 36)), escapeTD(truncate(portName, 50)),
		ts, s.BytesSent, s.BytesRecv,
	)
	return tdRow{
		table:    "st_node_network",
		nodeUUID: nodeUUID,
		sqlPart:  sqlPart,
		fallback: map[string]any{"ts": ts, "port_name": portName, "bytes_sent": s.BytesSent, "bytes_recv": s.BytesRecv},
	}
}

func buildAcceleratorRow(nodeUUID string, ts int64, s *gatewayv1.AcceleratorSample) tdRow {
	accID := resolveAcceleratorID(s)
	accName := s.Name
	if accName == "" {
		accName = accID
	}
	subtable := acceleratorSubtableName(nodeUUID, accID)
	sqlPart := fmt.Sprintf(
		"%s USING st_node_accelerator TAGS ('%s', '%s', '%s', '%s', '%s') VALUES (%d, %s, %s, %s, %s, %s, %s, %d)",
		subtable,
		escapeTD(truncate(nodeUUID, 36)),
		escapeTD(truncate(accID, 80)),
		escapeTD(truncate(s.AcceleratorType, 20)),
		escapeTD(truncate(s.Vendor, 50)),
		escapeTD(truncate(accName, 120)),
		ts,
		optFloat(s.HasUsage, s.Usage),
		optUint64(s.HasMemoryTotal, s.MemoryTotal),
		optUint64(s.HasMemoryUsed, s.MemoryUsed),
		optFloat(s.HasMemoryUsage, s.MemoryUsage),
		optFloat(s.HasTemperature, s.Temperature),
		optFloat(s.HasPower, s.Power),
		s.DeviceIndex,
	)
	return tdRow{
		table:    "st_node_accelerator",
		nodeUUID: nodeUUID,
		sqlPart:  sqlPart,
		fallback: map[string]any{
			"ts": ts, "accelerator_id": accID, "accelerator_type": s.AcceleratorType,
			"vendor": s.Vendor, "name": accName, "device_index": s.DeviceIndex,
			"usage":        nullableFloat(s.HasUsage, s.Usage),
			"memory_total": nullableUint(s.HasMemoryTotal, s.MemoryTotal),
			"memory_used":  nullableUint(s.HasMemoryUsed, s.MemoryUsed),
			"memory_usage": nullableFloat(s.HasMemoryUsage, s.MemoryUsage),
			"temperature":  nullableFloat(s.HasTemperature, s.Temperature),
			"power":        nullableFloat(s.HasPower, s.Power),
		},
	}
}

func buildAcceleratorProcessRow(nodeUUID string, ts int64, s *gatewayv1.AcceleratorProcessSample) tdRow {
	accID := truncate(strings.TrimSpace(s.AcceleratorId), 80)
	containerID := strings.TrimSpace(s.ContainerId)
	if containerID == "" {
		containerID = "host"
	}
	containerID = truncate(containerID, 128)
	subtable := perProcessGPUSubtableName(nodeUUID, accID, s.Pid, s.ProcessStartTimeNs)
	jobHint := truncate(s.JobIdHint, 128)

	sqlPart := fmt.Sprintf(
		"%s USING st_node_accelerator_process TAGS ('%s', '%s', %d, '%s', %d) VALUES (%d, %s, %s, %s, %s, '%s')",
		subtable,
		escapeTD(truncate(nodeUUID, 36)),
		escapeTD(accID),
		s.Pid,
		escapeTD(containerID),
		s.ProcessStartTimeNs,
		ts,
		optUint64(s.HasGpuMemUsedBytes, s.GpuMemUsedBytes),
		optFloat(s.HasSmUtilPct, s.SmUtilPct),
		optFloat(s.HasEncUtilPct, s.EncUtilPct),
		optFloat(s.HasDecUtilPct, s.DecUtilPct),
		escapeTD(jobHint),
	)
	return tdRow{
		table:    "st_node_accelerator_process",
		nodeUUID: nodeUUID,
		sqlPart:  sqlPart,
		fallback: map[string]any{
			"ts": ts, "accelerator_id": accID, "pid": s.Pid,
			"container_id": containerID, "process_start_time_ns": s.ProcessStartTimeNs,
			"gpu_mem_used_bytes": nullableUint(s.HasGpuMemUsedBytes, s.GpuMemUsedBytes),
			"sm_util_pct":        nullableFloat(s.HasSmUtilPct, s.SmUtilPct),
			"enc_util_pct":       nullableFloat(s.HasEncUtilPct, s.EncUtilPct),
			"dec_util_pct":       nullableFloat(s.HasDecUtilPct, s.DecUtilPct),
			"job_id_hint":        jobHint,
		},
	}
}

func buildDiskHealthRow(nodeUUID string, ts int64, s *gatewayv1.DiskHealthSample) tdRow {
	fp := truncate(strings.TrimSpace(s.DeviceFingerprint), 128)
	subtable := diskHealthSubtableName(nodeUUID, fp)
	sqlPart := fmt.Sprintf(
		"%s USING st_node_disk_health TAGS ('%s', '%s') VALUES (%d, %s, %s, %s, %s, %s)",
		subtable,
		escapeTD(truncate(nodeUUID, 36)),
		escapeTD(fp),
		ts,
		optInt32(s.HasTemperatureC, s.TemperatureC),
		optInt32(s.HasWearLevelPercent, s.WearLevelPercent),
		optInt64(s.HasPowerOnHours, s.PowerOnHours),
		optInt64(s.HasReallocatedSectors, s.ReallocatedSectors),
		optInt32(s.HasStatusCode, s.StatusCode),
	)
	return tdRow{
		table:    "st_node_disk_health",
		nodeUUID: nodeUUID,
		sqlPart:  sqlPart,
		fallback: map[string]any{
			"ts": ts, "device_fingerprint": fp,
			"temperature_c":       nullableInt32(s.HasTemperatureC, s.TemperatureC),
			"wear_level_percent":  nullableInt32(s.HasWearLevelPercent, s.WearLevelPercent),
			"power_on_hours":      nullableInt64(s.HasPowerOnHours, s.PowerOnHours),
			"reallocated_sectors": nullableInt64(s.HasReallocatedSectors, s.ReallocatedSectors),
			"status_code":         nullableInt32(s.HasStatusCode, s.StatusCode),
		},
	}
}

func buildPluginMetricRow(nodeUUID string, ts int64, s *gatewayv1.PluginMetricSample) tdRow {
	pluginID := truncate(strings.TrimSpace(s.PluginId), 100)
	projectID := truncate(strings.TrimSpace(s.ProjectId), 128)
	streamName := truncate(strings.TrimSpace(s.Stream), 80)
	entityID := truncate(strings.TrimSpace(s.EntityId), 128)
	metricName := truncate(strings.TrimSpace(s.MetricName), 160)
	source := truncate(strings.TrimSpace(s.Source), 32)
	subtable := pluginMetricSubtableName(pluginID, projectID, streamName, entityID)

	sqlPart := fmt.Sprintf(
		"%s USING st_plugin_metric TAGS ('%s', '%s', '%s', '%s') VALUES (%d, '%s', %d, %s, '%s', %d)",
		subtable,
		escapeTD(pluginID), escapeTD(projectID), escapeTD(streamName), escapeTD(entityID),
		ts, escapeTD(metricName), s.Sequence, fmtFloat(s.NumericValue), escapeTD(source), s.Partition,
	)
	return tdRow{
		table:    "st_plugin_metric",
		nodeUUID: nodeUUID,
		sqlPart:  sqlPart,
		fallback: map[string]any{
			"ts": ts, "plugin_id": pluginID, "project_id": projectID,
			"stream": streamName, "entity_id": entityID, "metric_name": metricName,
			"sequence": s.Sequence, "numeric_value": s.NumericValue,
			"source": source, "partition": s.Partition, "sample_key": s.SampleKey,
		},
	}
}

// resolveTs 返回样本时间戳；未上报时回落批次默认时间。
func resolveTs(tsMs, defaultTs int64) int64 {
	if tsMs > 0 {
		return tsMs
	}
	return defaultTs
}

// resolveAcceleratorID 返回加速器稳定标识：优先上报值，缺失时以
// vendor_type_index 合成。
func resolveAcceleratorID(s *gatewayv1.AcceleratorSample) string {
	if strings.TrimSpace(s.AcceleratorId) != "" {
		return strings.TrimSpace(s.AcceleratorId)
	}
	vendor := s.Vendor
	if vendor == "" {
		vendor = "unknown"
	}
	kind := s.AcceleratorType
	if kind == "" {
		kind = "accelerator"
	}
	return fmt.Sprintf("%s_%s_%d", vendor, kind, s.DeviceIndex)
}

// networkSubtableName 生成网卡子表名：UUID 安全化 + 端口名清洗 + 端口名
// 摘要后缀（防同名碰撞与超长）。
func networkSubtableName(nodeUUID, portName string) string {
	uuidSafe := strings.ReplaceAll(nodeUUID, "-", "_")
	sum := sha256.Sum256([]byte(portName))
	digest := hex.EncodeToString(sum[:])[:16]
	return fmt.Sprintf("d_node_network_%s_%s_%s", uuidSafe, networkPortIdentifier(portName), digest)
}

// networkPortIdentifier 将端口名清洗为子表名安全片段（字母数字下划线，
// 限长 40，空值回落 unknown）。
func networkPortIdentifier(portName string) string {
	replaced := strings.NewReplacer(".", "_", "-", "_", " ", "_").Replace(portName)
	if len(replaced) > 40 {
		replaced = replaced[:40]
	}
	var b strings.Builder
	for _, r := range replaced {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "unknown"
	}
	return out
}

// acceleratorSubtableName 生成加速器子表名（标识清洗 + 摘要后缀防碰撞）。
func acceleratorSubtableName(nodeUUID, accID string) string {
	uuidSafe := strings.ReplaceAll(nodeUUID, "-", "_")
	sum := sha256.Sum256([]byte(accID))
	digest := hex.EncodeToString(sum[:])[:16]
	return fmt.Sprintf("d_node_accelerator_%s_%s_%s", uuidSafe, safeIdentifier(accID, 60), digest)
}

// perProcessGPUSubtableName 生成按进程加速器采样子表名：pid + 进程启动
// 时间参与摘要，保证同一 PID 重启后落入新子表。
func perProcessGPUSubtableName(nodeUUID, accID string, pid int32, startNs int64) string {
	uuidSafe := safeIdentifier(strings.ReplaceAll(nodeUUID, "-", "_"), 48)
	accSafe := safeIdentifier(accID, 40)
	raw := fmt.Sprintf("%s:%s:%d:%d", nodeUUID, accID, pid, startNs)
	sum := sha1.Sum([]byte(raw))
	digest := hex.EncodeToString(sum[:])[:12]
	return fmt.Sprintf("d_node_accelerator_process_%s_%s_%d_%s", uuidSafe, accSafe, pid, digest)
}

// diskHealthSubtableName 生成磁盘健康子表名（设备指纹清洗 + 摘要后缀）。
func diskHealthSubtableName(nodeUUID, fp string) string {
	uuidSafe := strings.ReplaceAll(nodeUUID, "-", "_")
	var b strings.Builder
	for _, r := range fp {
		if b.Len() >= 48 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	safe := b.String()
	if safe == "" {
		safe = "unknown"
	}
	sum := sha1.Sum([]byte(fp))
	digest := hex.EncodeToString(sum[:])[:8]
	return fmt.Sprintf("d_node_disk_health_%s_%s_%s", uuidSafe, safe, digest)
}

// pluginMetricSubtableName 生成插件指标子表名：插件 ID 安全化 + 四元组
// （插件/项目/流/实体）摘要，避免标签值进入表名。
func pluginMetricSubtableName(pluginID, projectID, streamName, entityID string) string {
	pluginSafe := safeIdentifier(pluginID, 32)
	raw := fmt.Sprintf("%s:%s:%s:%s", pluginID, projectID, streamName, entityID)
	sum := sha1.Sum([]byte(raw))
	digest := hex.EncodeToString(sum[:])[:16]
	return fmt.Sprintf("d_plugin_metric_%s_%s", pluginSafe, digest)
}

// safeIdentifier 将任意值清洗为 TDengine 子表名安全片段（字母数字，
// 限长，空值回落 unknown）。
func safeIdentifier(val string, maxLen int) string {
	var b strings.Builder
	for _, r := range val {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = "unknown"
	}
	if len(out) > maxLen {
		return out[:maxLen]
	}
	return out
}

// escapeTD 转义 SQL 字符串字面量中的单引号（TDengine 双写转义）。
func escapeTD(v string) string {
	return strings.ReplaceAll(v, "'", "''")
}

// truncate 按字节长度截断以匹配 TDengine 列宽。
func truncate(v string, maxLen int) string {
	if len(v) <= maxLen {
		return v
	}
	return v[:maxLen]
}

// fmtFloat 格式化浮点数；NaN/Inf 输出 NULL（TDengine 不接受非法浮点字面量）。
func fmtFloat(v float64) string {
	if !isFinite(v) {
		return "NULL"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// optFloat 可选浮点列：未上报或非有限值输出 NULL。
func optFloat(present bool, v float64) string {
	if !present || !isFinite(v) {
		return "NULL"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// optUint64 可选无符号整型列：未上报输出 NULL。
func optUint64(present bool, v uint64) string {
	if !present {
		return "NULL"
	}
	return strconv.FormatUint(v, 10)
}

// optInt32 可选 32 位整型列：未上报输出 NULL。
func optInt32(present bool, v int32) string {
	if !present {
		return "NULL"
	}
	return strconv.FormatInt(int64(v), 10)
}

// optInt64 可选 64 位整型列：未上报输出 NULL。
func optInt64(present bool, v int64) string {
	if !present {
		return "NULL"
	}
	return strconv.FormatInt(v, 10)
}

// nullableFloat 降级行浮点字段：未上报或非有限值置 nil（JSON null）。
func nullableFloat(present bool, v float64) any {
	if !present || !isFinite(v) {
		return nil
	}
	return v
}

// nullableUint 降级行无符号整型字段：未上报置 nil。
func nullableUint(present bool, v uint64) any {
	if !present {
		return nil
	}
	return v
}

// nullableInt32 降级行 32 位整型字段：未上报置 nil。
func nullableInt32(present bool, v int32) any {
	if !present {
		return nil
	}
	return v
}

// nullableInt64 降级行 64 位整型字段：未上报置 nil。
func nullableInt64(present bool, v int64) any {
	if !present {
		return nil
	}
	return v
}

// --- 边沿触发告警状态机 ---

// AlarmRule 是节点告警规则（存于 Redis sm:node:alarm_rule:<uuid>，
// 网关侧缓存 15s）；各通道独立开关与阈值。
type AlarmRule struct {
	Enable               bool             `json:"enable"`
	DelaySeconds         int              `json:"delay_seconds"`
	ConsecutiveThreshold int              `json:"consecutive_threshold"`
	Interval             int              `json:"interval"`
	CPU                  ThresholdRule    `json:"cpu"`
	Memory               MemoryRule       `json:"memory"`
	Network              NetworkAlarmRule `json:"network"`
	Disk                 []DiskAlarmRule  `json:"disk"`
}

// ThresholdRule 是单指标阈值规则（如 CPU 使用率百分比）。
type ThresholdRule struct {
	Enable    bool    `json:"enable"`
	Threshold float64 `json:"threshold"`
}

// MemoryRule 是内存告警规则：阈值为使用百分比；MemoryTotal 为节点未上报
// 总内存时的回落基数。
type MemoryRule struct {
	Enable      bool    `json:"enable"`
	Threshold   float64 `json:"threshold"`
	MemoryTotal uint64  `json:"memory_total"`
}

// NetworkAlarmRule 是网卡流量告警规则：阈值带单位（KiB/s ~ TiB/s，
// 经 networkRateToBytes 换算）；评估对象为 _all 聚合样本。
type NetworkAlarmRule struct {
	Enable            bool    `json:"enable"`
	SendThreshold     float64 `json:"send_threshold"`
	SendThresholdUnit string  `json:"send_threshold_unit"`
	RecvThreshold     float64 `json:"receive_threshold"`
	RecvThresholdUnit string  `json:"receive_threshold_unit"`
}

// DiskAlarmRule 是磁盘分区告警规则：按设备名匹配分区；Enable 为 nil 时
// 视为启用（兼容旧规则格式）。
type DiskAlarmRule struct {
	Device    string  `json:"device"`
	Enable    *bool   `json:"enable,omitempty"`
	Threshold float64 `json:"threshold"`
}

// cachedAlarmRule 是告警规则的本地缓存条目（含拉取时刻，TTL 15s）。
type cachedAlarmRule struct {
	rule      *AlarmRule
	fetchedAt time.Time
}

// channelAlarmState 是单告警通道的边沿状态：连续越限计数、首次越限时刻
// 与当前是否处于告警态。
type channelAlarmState struct {
	breachCount   int
	firstBreachAt time.Time
	alerting      bool
}

// nodeAlarmState 是单节点全部告警通道的状态集合。
type nodeAlarmState struct {
	channels map[string]*channelAlarmState
}

// evaluateAlarms 对实时批次执行边沿触发评估：连续越限计数达到阈值且满足
// 延迟窗口才进入告警态，回落即恢复；状态迁移经 node.alarm.transition 事件
// 发布（仅迁移时发布，不逐批重复）。
func (in *Ingestor) evaluateAlarms(ctx context.Context, nodeUUID string, usage *gatewayv1.NodeUsageSample, nets []*gatewayv1.NetworkSample) {
	rule := in.loadAlarmRule(ctx, nodeUUID)
	if rule == nil || !rule.Enable {
		return
	}

	minConsecutive := rule.ConsecutiveThreshold
	if minConsecutive <= 0 {
		minConsecutive = 1
	}
	delay := time.Duration(rule.DelaySeconds) * time.Second
	now := time.Now()

	type checkItem struct {
		channel   string
		breached  bool
		value     float64
		threshold float64
	}
	var checks []checkItem

	if usage != nil {
		if rule.CPU.Enable && rule.CPU.Threshold > 0 {
			checks = append(checks, checkItem{
				channel:   "cpu",
				breached:  usage.CpuUsage >= rule.CPU.Threshold,
				value:     usage.CpuUsage,
				threshold: rule.CPU.Threshold,
			})
		}
		memTotal := usage.MemoryTotal
		if memTotal == 0 {
			memTotal = rule.Memory.MemoryTotal
		}
		if rule.Memory.Enable && rule.Memory.Threshold > 0 && memTotal > 0 {
			memPct := (float64(usage.MemoryUsed) / float64(memTotal)) * 100.0
			checks = append(checks, checkItem{
				channel:   "memory",
				breached:  memPct >= rule.Memory.Threshold,
				value:     math.Round(memPct*10) / 10,
				threshold: rule.Memory.Threshold,
			})
		}
		for _, dr := range rule.Disk {
			if dr.Device == "" || dr.Threshold <= 0 || (dr.Enable != nil && !*dr.Enable) {
				continue
			}
			for _, p := range usage.DiskPartitions {
				if p != nil && p.Device == dr.Device && p.Total > 0 {
					pct := (float64(p.Used) / float64(p.Total)) * 100.0
					checks = append(checks, checkItem{
						channel:   "disk:" + dr.Device,
						breached:  pct >= dr.Threshold,
						value:     math.Round(pct*10) / 10,
						threshold: dr.Threshold,
					})
					break
				}
			}
		}
	}

	if rule.Network.Enable {
		var allNet *gatewayv1.NetworkSample
		for _, n := range nets {
			if n.PortName == "_all" {
				allNet = n
				break
			}
		}
		if allNet != nil {
			sendThresh := networkRateToBytes(rule.Network.SendThreshold, rule.Network.SendThresholdUnit)
			if sendThresh > 0 {
				checks = append(checks, checkItem{
					channel:   "network.send",
					breached:  float64(allNet.BytesSent) >= sendThresh,
					value:     float64(allNet.BytesSent),
					threshold: sendThresh,
				})
			}
			recvThresh := networkRateToBytes(rule.Network.RecvThreshold, rule.Network.RecvThresholdUnit)
			if recvThresh > 0 {
				checks = append(checks, checkItem{
					channel:   "network.recv",
					breached:  float64(allNet.BytesRecv) >= recvThresh,
					value:     float64(allNet.BytesRecv),
					threshold: recvThresh,
				})
			}
		}
	}

	if len(checks) == 0 {
		return
	}

	type transition struct {
		channel   string
		fromState string
		toState   string
		active    bool
		value     float64
		threshold float64
		count     int
	}
	var transitions []transition

	in.alarmMu.Lock()
	ns := in.alarmStates[nodeUUID]
	if ns == nil {
		ns = &nodeAlarmState{channels: make(map[string]*channelAlarmState)}
		in.alarmStates[nodeUUID] = ns
	}
	for _, chk := range checks {
		cs := ns.channels[chk.channel]
		if cs == nil {
			cs = &channelAlarmState{}
			ns.channels[chk.channel] = cs
		}
		if chk.breached {
			if cs.breachCount == 0 {
				cs.firstBreachAt = now
			}
			cs.breachCount++
			if !cs.alerting && cs.breachCount >= minConsecutive && (delay <= 0 || now.Sub(cs.firstBreachAt) >= delay) {
				cs.alerting = true
				transitions = append(transitions, transition{
					channel:   chk.channel,
					fromState: "normal",
					toState:   "alerting",
					active:    true,
					value:     chk.value,
					threshold: chk.threshold,
					count:     cs.breachCount,
				})
			}
		} else {
			cs.breachCount = 0
			cs.firstBreachAt = time.Time{}
			if cs.alerting {
				cs.alerting = false
				transitions = append(transitions, transition{
					channel:   chk.channel,
					fromState: "alerting",
					toState:   "normal",
					active:    false,
					value:     chk.value,
					threshold: chk.threshold,
					count:     0,
				})
			}
		}
	}
	in.alarmMu.Unlock()

	if in.opts.Events != nil {
		for _, tr := range transitions {
			_, _ = in.opts.Events.PublishEvent(ctx, "node.alarm.transition", nodeUUID, map[string]any{
				"node_uuid":         nodeUUID,
				"channel":           tr.channel,
				"from_state":        tr.fromState,
				"to_state":          tr.toState,
				"active":            tr.active,
				"value":             tr.value,
				"threshold":         tr.threshold,
				"consecutive_count": tr.count,
				"ts_ms":             now.UnixMilli(),
			})
		}
	}
}

// loadAlarmRule 从 Redis 读取节点告警规则，本地缓存 15s（含空结果缓存，
// 避免无规则节点逐批打 Redis）。
func (in *Ingestor) loadAlarmRule(ctx context.Context, nodeUUID string) *AlarmRule {
	if in.opts.Redis == nil {
		return nil
	}
	now := time.Now()
	in.alarmMu.Lock()
	cached, ok := in.ruleCache[nodeUUID]
	in.alarmMu.Unlock()
	if ok && now.Sub(cached.fetchedAt) < alarmRuleCacheTTL {
		return cached.rule
	}

	raw, err := in.opts.Redis.Get(ctx, RedisKeyAlarmRulePrefix+nodeUUID).Result()
	var parsed *AlarmRule
	if err == nil && strings.TrimSpace(raw) != "" {
		var r AlarmRule
		if json.Unmarshal([]byte(raw), &r) == nil {
			parsed = &r
		}
	}

	in.alarmMu.Lock()
	in.ruleCache[nodeUUID] = cachedAlarmRule{rule: parsed, fetchedAt: now}
	in.alarmMu.Unlock()
	return parsed
}

// networkRateToBytes 将带单位的流量阈值换算为字节速率；非正阈值返回 0
// （视为未启用）。
func networkRateToBytes(value float64, unit string) float64 {
	if value <= 0 {
		return 0
	}
	switch unit {
	case "KiB/s":
		return value * 1024
	case "MiB/s":
		return value * 1024 * 1024
	case "GiB/s":
		return value * 1024 * 1024 * 1024
	case "TiB/s":
		return value * 1024 * 1024 * 1024 * 1024
	default:
		return value
	}
}
