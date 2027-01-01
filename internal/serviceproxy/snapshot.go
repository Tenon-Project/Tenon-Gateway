// Package serviceproxy 实现注册插件服务的网关代理核心：与 Panel 的快照/增量
// 同步（StateStore）、不可变路由与授权表（Snapshot）、流配额登记、票据交换
// 鉴权，以及直连/节点隧道/单跳 relay 三种传输。控制面失联时按
// deny/grace/until_expiry 降级，绝不凭过期数据放行。
package serviceproxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// RedisChannelServiceProxyNotify 是 Panel 广播服务代理变更的 Pub/Sub 频道。
	RedisChannelServiceProxyNotify = "sm:gw:svc:notify"
	// snapshotPageSize 是快照分页拉取的页大小。
	snapshotPageSize = 500
)

var (
	// ErrCursorExpired 变更游标过期（HTTP 410）。
	ErrCursorExpired = errors.New("gateway change cursor expired (HTTP 410)")
	// ErrSnapshotExpired 快照分页过期（HTTP 410）。
	ErrSnapshotExpired = errors.New("gateway snapshot pagination expired (HTTP 410)")
	// ErrRevisionGap 变更流检测到修订号缺口。
	ErrRevisionGap = errors.New("gateway change stream revision gap detected")
)

// TargetRule 定义 PolicyEntry 内管理员批准的上游目标规则。
type TargetRule struct {
	Binding      string   `json:"binding"`
	Transport    string   `json:"transport"`
	ProofKind    string   `json:"proof_kind"`
	NodeScope    []string `json:"node_scope"`
	AllowedCIDRs []string `json:"allowed_cidrs"`
	Ports        []any    `json:"ports"`
	Scheme       string   `json:"scheme"`
	AllowedHosts []string `json:"allowed_hosts"`
}

// EntryRule 定义 PolicyEntry 内管理员批准的入口绑定。
type EntryRule struct {
	Kind              string `json:"kind"`
	Binding           string `json:"binding"`
	Host              string `json:"host"`
	Zone              string `json:"zone"`
	Prefix            string `json:"prefix"`
	TrustedSameOrigin bool   `json:"trusted_same_origin"`
}

// PolicyEntry 是同步来的 GatewayPolicy 的不可变网关表示。
type PolicyEntry struct {
	ID            string       `json:"id"`
	OwnerPluginID string       `json:"owner_plugin_id"`
	Service       string       `json:"service"`
	Version       uint64       `json:"version"`
	EntryRules    []EntryRule  `json:"entry_rules"`
	TargetRules   []TargetRule `json:"target_rules"`
	AllowPublic   bool         `json:"allow_public"`
	OutageMode    string       `json:"outage_mode"`
	GraceSeconds  int          `json:"grace_seconds"`
	Enabled       bool         `json:"enabled"`
}

// EndpointEntry 是同步来的 GatewayEndpoint 的不可变网关表示。
type EndpointEntry struct {
	ID             string     `json:"id"`
	PolicyID       string     `json:"policy_id"`
	OwnerPluginID  string     `json:"owner_plugin_id"`
	Service        string     `json:"service"`
	ResourceID     string     `json:"resource_id"`
	BindingName    string     `json:"binding_name"`
	Transport      string     `json:"transport"`
	ProofKind      string     `json:"proof_kind"`
	NodeUUID       string     `json:"node_uuid"`
	InstanceID     string     `json:"instance_id"`
	Generation     uint64     `json:"generation"`
	BindingRef     string     `json:"binding_ref"`
	Scheme         string     `json:"scheme"`
	TargetHost     string     `json:"target_host"`
	TargetPort     int        `json:"target_port"`
	ReadinessState string     `json:"readiness_state"`
	ExpiresAt      *time.Time `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at"`
}

// RouteEntry 是同步来的 GatewayRoute 的不可变网关表示。
type RouteEntry struct {
	ID                 string     `json:"id"`
	PolicyID           string     `json:"policy_id"`
	PolicyVersion      uint64     `json:"policy_version"`
	OwnerPluginID      string     `json:"owner_plugin_id"`
	Service            string     `json:"service"`
	NamespaceID        string     `json:"namespace_id"`
	HostAscii          string     `json:"host_ascii"`
	EndpointID         string     `json:"endpoint_id"`
	EndpointGeneration uint64     `json:"endpoint_generation"`
	ResourceID         string     `json:"resource_id"`
	PathPrefix         string     `json:"path_prefix"`
	Access             string     `json:"access"`
	Protocols          []string   `json:"protocols"`
	Version            uint64     `json:"version"`
	LeaseID            string     `json:"lease_id"`
	ExpiresAt          *time.Time `json:"expires_at"`
	State              string     `json:"state"`
	Revision           uint64     `json:"revision"`
	OutageMode         string     `json:"outage_mode"`
	GraceSeconds       int        `json:"grace_seconds"`
}

// SupportsProtocol 检查路由是否声明支持 "http" 或 "websocket"。
func (r *RouteEntry) SupportsProtocol(protoName string) bool {
	if r == nil {
		return false
	}
	want := strings.ToLower(strings.TrimSpace(protoName))
	for _, p := range r.Protocols {
		if strings.ToLower(strings.TrimSpace(p)) == want {
			return true
		}
	}
	return false
}

// CookiePath 返回本路由会话 Cookie 最窄的规范化 Path 属性。
func (r *RouteEntry) CookiePath() string {
	if r == nil {
		return "/"
	}
	return normalizeStoredPrefix(r.PathPrefix)
}

// RevokedGenerationEntry 对应 Panel 快照 API 返回的墓碑条目。
type RevokedGenerationEntry struct {
	RouteID            string `json:"route_id"`
	RouteVersion       uint64 `json:"route_version"`
	EndpointID         string `json:"endpoint_id"`
	EndpointGeneration uint64 `json:"endpoint_generation"`
	State              string `json:"state"`
}

// GrantEpochEntry 对应 Panel 返回的最小有效授权世代。
type GrantEpochEntry struct {
	PolicyID      string `json:"policy_id"`
	OwnerPluginID string `json:"owner_plugin_id"`
	Service       string `json:"service"`
	ResourceID    string `json:"resource_id"`
	SubjectKey    string `json:"subject_key"`
	Epoch         uint64 `json:"epoch"`
}

// ChangeRecord 表示 Panel 的一条有序 GatewayChange 项。
type ChangeRecord struct {
	Revision      uint64         `json:"revision"`
	Kind          string         `json:"kind"`
	ObjectID      string         `json:"object_id"`
	ObjectVersion uint64         `json:"object_version"`
	Payload       map[string]any `json:"payload"`
}

// SnapshotPayload 表示 Panel 快照响应的单页或完整负载。
type SnapshotPayload struct {
	SnapshotID         string                   `json:"snapshot_id"`
	Revision           uint64                   `json:"revision"`
	Page               int                      `json:"page"`
	PageSize           int                      `json:"page_size"`
	TotalPages         int                      `json:"total_pages"`
	HasMore            bool                     `json:"has_more"`
	Policies           []PolicyEntry            `json:"policies"`
	Endpoints          []EndpointEntry          `json:"endpoints"`
	Routes             []RouteEntry             `json:"routes"`
	RevokedGenerations []RevokedGenerationEntry `json:"revoked_generations"`
	GrantEpochs        []GrantEpochEntry        `json:"grant_epochs"`
	NodeSignKeys       map[string]string        `json:"node_sign_keys"`
}

// Snapshot 是不可变的时间点路由与授权表，原子换入。
type Snapshot struct {
	Revision         uint64
	Policies         map[string]*PolicyEntry
	Endpoints        map[string]*EndpointEntry
	Routes           map[string]*RouteEntry
	RevokedRoutes    map[string]uint64 // route_id -> max revoked version
	RevokedEndpoints map[string]uint64 // endpoint_id -> max revoked generation
	GrantEpochs      map[string]uint64 // "policy_id|resource_id|subject_key" -> min epoch
	BlockedRoutes    map[string]string // route_id -> gap reason
	Matcher          *Matcher
}

// grantEpochMapKey 拼接授权世代表键（policy_id|resource_id|subject_key）。
func grantEpochMapKey(policyID, resourceID, subjectKey string) string {
	return policyID + "|" + resourceID + "|" + subjectKey
}

// MinGrantEpoch 返回可接受的用户与资源通配授权世代下限（默认 1）。
func (s *Snapshot) MinGrantEpoch(policyID, resourceID, subjectKey string) (userMin uint64, wildcardMin uint64) {
	userMin = 1
	wildcardMin = 1
	if s == nil {
		return
	}
	for _, res := range []string{resourceID, "*"} {
		if v := s.GrantEpochs[grantEpochMapKey(policyID, res, subjectKey)]; v > userMin {
			userMin = v
		}
		if v := s.GrantEpochs[grantEpochMapKey(policyID, res, "*")]; v > wildcardMin {
			wildcardMin = v
		}
	}
	return
}

// StateStore 管理 Snapshot 原子替换、控制面同步健康与内存节点签名密钥。
type StateStore struct {
	GatewayID      string
	BootID         string
	PanelURL       string
	InternalSecret string
	SyncInterval   time.Duration
	HTTPClient     *http.Client
	Redis          redis.UniversalClient
	Streams        *StreamRegistry
	OnGrantRevoked func(policyID, resourceID, subjectKey string, newEpoch uint64)
	OnRouteRevoked func(routeID string, maxVersion uint64)

	current atomic.Pointer[Snapshot]

	healthMu          sync.RWMutex
	ready             bool
	inOutage          bool
	lastHealthySyncAt time.Time
	outageTimer       *time.Timer

	keyMu        sync.RWMutex
	nodeSignKeys map[string]string

	syncMu sync.Mutex
}

// NewStateStore 构造带全新 per-boot UUID 的 StateStore。
func NewStateStore(
	gatewayID, panelURL, internalSecret string,
	streams *StreamRegistry,
	rdb redis.UniversalClient,
	httpClient *http.Client,
	syncInterval time.Duration,
) *StateStore {
	if syncInterval <= 0 {
		syncInterval = 5 * time.Second
	}
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	s := &StateStore{
		GatewayID:      gatewayID,
		BootID:         newRandomUUID(),
		PanelURL:       strings.TrimRight(panelURL, "/"),
		InternalSecret: internalSecret,
		SyncInterval:   syncInterval,
		HTTPClient:     httpClient,
		Redis:          rdb,
		Streams:        streams,
		nodeSignKeys:   make(map[string]string),
	}
	empty := &Snapshot{
		Policies:         make(map[string]*PolicyEntry),
		Endpoints:        make(map[string]*EndpointEntry),
		Routes:           make(map[string]*RouteEntry),
		RevokedRoutes:    make(map[string]uint64),
		RevokedEndpoints: make(map[string]uint64),
		GrantEpochs:      make(map[string]uint64),
		BlockedRoutes:    make(map[string]string),
		Matcher:          NewMatcher(nil, nil, nil, nil),
	}
	s.current.Store(empty)
	return s
}

// Current 无锁返回当前不可变 Snapshot。
func (s *StateStore) Current() *Snapshot {
	return s.current.Load()
}

// Health 返回副本当前的 SyncHealth 快照。
func (s *StateStore) Health() SyncHealth {
	s.healthMu.RLock()
	defer s.healthMu.RUnlock()
	return SyncHealth{
		Ready:             s.ready,
		InOutage:          s.inOutage,
		LastHealthySyncAt: s.lastHealthySyncAt,
	}
}

// MarkHealthy 记录 `at` 时刻成功的控制面同步检查。
func (s *StateStore) MarkHealthy(at time.Time) {
	s.healthMu.Lock()
	s.ready = true
	s.inOutage = false
	s.lastHealthySyncAt = at
	if s.outageTimer != nil {
		s.outageTimer.Stop()
		s.outageTimer = nil
	}
	s.healthMu.Unlock()
}

// MarkOutage 标记控制面连接丢失，不重置 LastHealthySyncAt。
func (s *StateStore) MarkOutage() {
	s.healthMu.Lock()
	s.inOutage = true
	s.healthMu.Unlock()
	s.enforceActiveStreams()
}

// enforceActiveStreams 把精确状态、权威与中断策略应用到在早期健康快照下启动的流。
// 中断期间调度最早的有界截止；重试不能重置最后健康时间。
func (s *StateStore) enforceActiveStreams() {
	if s.Streams == nil {
		return
	}
	snap := s.Current()
	health := s.Health()
	now := time.Now()
	var next time.Time
	for _, reg := range s.Streams.registrations() {
		rt := snap.Routes[reg.RouteID]
		pol := snap.Policies[reg.PolicyID]
		ep := snap.Endpoints[reg.EndpointID]
		session := &SessionRecord{SubjectKey: reg.SubjectKey, UserGrantEpoch: reg.UserGrantEpoch, WildcardGrantEpoch: reg.WildcardGrantEpoch, ExpiresAt: reg.SessionExpiresAt}
		valid := rt != nil && pol != nil && ep != nil && rt.Version == reg.RouteVersion &&
			rt.PolicyID == reg.PolicyID && rt.PolicyVersion == reg.PolicyVersion && pol.Version == reg.PolicyVersion &&
			rt.EndpointID == reg.EndpointID && rt.EndpointGeneration == reg.EndpointGeneration && ep.Generation == reg.EndpointGeneration &&
			snap.BlockedRoutes[reg.RouteID] == "" && snap.RevokedRoutes[reg.RouteID] < reg.RouteVersion &&
			snap.RevokedEndpoints[reg.EndpointID] < reg.EndpointGeneration && validSessionForRoute(snap, rt, pol, session)
		if !valid {
			if reg.Cancel != nil {
				reg.Cancel()
			}
			continue
		}
		decision := CanServe(now, rt, pol, ep, session, health)
		if !decision.Allowed {
			if reg.Cancel != nil {
				reg.Cancel()
			}
			continue
		}
		if health.InOutage && !decision.Deadline.IsZero() && (next.IsZero() || decision.Deadline.Before(next)) {
			next = decision.Deadline
		}
	}
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	// 已恢复或不同健康世代不得继承旧定时器。
	if !s.inOutage || !health.InOutage || !s.lastHealthySyncAt.Equal(health.LastHealthySyncAt) {
		return
	}
	if s.outageTimer != nil {
		s.outageTimer.Stop()
		s.outageTimer = nil
	}
	if !next.IsZero() {
		s.outageTimer = time.AfterFunc(time.Until(next), s.enforceActiveStreams)
	}
}

// SetNodeSignKey 存储或更新内存节点签名密钥（绝不持久化或记日志）。
func (s *StateStore) SetNodeSignKey(nodeUUID, secret string) {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	if norm == "" || secret == "" {
		return
	}
	s.keyMu.Lock()
	s.nodeSignKeys[norm] = secret
	s.keyMu.Unlock()
}

// NodeSignKey 取 nodeUUID 的内存签名密钥。
func (s *StateStore) NodeSignKey(nodeUUID string) string {
	norm := strings.ToLower(strings.TrimSpace(nodeUUID))
	s.keyMu.RLock()
	val := s.nodeSignKeys[norm]
	s.keyMu.RUnlock()
	return val
}

// InstallSnapshot 从完整 SnapshotPayload 构建不可变 Snapshot 并原子换入。
func (s *StateStore) InstallSnapshot(payload SnapshotPayload, syncedAt time.Time) *Snapshot {
	policies := make(map[string]*PolicyEntry, len(payload.Policies))
	for i := range payload.Policies {
		cp := payload.Policies[i]
		policies[cp.ID] = &cp
	}

	revokedEndpoints := make(map[string]uint64)
	revokedRoutes := make(map[string]uint64)
	for _, rg := range payload.RevokedGenerations {
		if rg.RouteID != "" && rg.RouteVersion > revokedRoutes[rg.RouteID] {
			revokedRoutes[rg.RouteID] = rg.RouteVersion
		}
		if rg.EndpointID != "" && rg.EndpointGeneration > revokedEndpoints[rg.EndpointID] {
			revokedEndpoints[rg.EndpointID] = rg.EndpointGeneration
		}
	}

	endpoints := make(map[string]*EndpointEntry, len(payload.Endpoints))
	for i := range payload.Endpoints {
		cp := payload.Endpoints[i]
		if cp.RevokedAt != nil && cp.Generation > revokedEndpoints[cp.ID] {
			revokedEndpoints[cp.ID] = cp.Generation
		}
		endpoints[cp.ID] = &cp
	}

	routes := make(map[string]*RouteEntry, len(payload.Routes))
	for i := range payload.Routes {
		cp := payload.Routes[i]
		if cp.Version <= revokedRoutes[cp.ID] {
			continue
		}
		if cp.EndpointGeneration <= revokedEndpoints[cp.EndpointID] {
			continue
		}
		if cp.State == "active" || cp.State == "pending" {
			routes[cp.ID] = &cp
		} else if cp.Version > revokedRoutes[cp.ID] {
			revokedRoutes[cp.ID] = cp.Version
		}
	}

	grantEpochs := make(map[string]uint64, len(payload.GrantEpochs))
	for _, ge := range payload.GrantEpochs {
		k := grantEpochMapKey(ge.PolicyID, ge.ResourceID, ge.SubjectKey)
		if ge.Epoch > grantEpochs[k] {
			grantEpochs[k] = ge.Epoch
		}
	}

	for nu, key := range payload.NodeSignKeys {
		s.SetNodeSignKey(nu, key)
	}

	prev := s.Current()
	// 与先前观测的墓碑单调合并，过期页绝不复活墓碑。
	if prev != nil {
		for rid, ver := range prev.RevokedRoutes {
			if ver > revokedRoutes[rid] {
				revokedRoutes[rid] = ver
			}
			if curRt, exists := routes[rid]; exists && curRt.Version <= ver {
				delete(routes, rid)
			}
		}
		for eid, gen := range prev.RevokedEndpoints {
			if gen > revokedEndpoints[eid] {
				revokedEndpoints[eid] = gen
			}
		}
		for gk, ep := range prev.GrantEpochs {
			if ep > grantEpochs[gk] {
				grantEpochs[gk] = ep
			}
		}
	}

	next := &Snapshot{
		Revision:         payload.Revision,
		Policies:         policies,
		Endpoints:        endpoints,
		Routes:           routes,
		RevokedRoutes:    revokedRoutes,
		RevokedEndpoints: revokedEndpoints,
		GrantEpochs:      grantEpochs,
		BlockedRoutes:    make(map[string]string),
		Matcher:          NewMatcher(routes, policies, endpoints, nil),
	}
	s.current.Store(next)
	if !syncedAt.IsZero() {
		s.MarkHealthy(syncedAt)
	}

	// 取消新加载快照中路由/端点/授权已撤销的全部活跃流。
	if s.Streams != nil {
		for rid, ver := range revokedRoutes {
			s.Streams.CancelByRoute(rid, ver)
		}
		for eid, gen := range revokedEndpoints {
			s.Streams.CancelByEndpoint(eid, gen)
		}
	}
	s.enforceActiveStreams()
	return next
}

// ApplyBatch 原子应用有序变更批次，检测缺口并防止墓碑复活。
func (s *StateStore) ApplyBatch(changes []ChangeRecord, nodeKeys map[string]string) error {
	for nu, key := range nodeKeys {
		s.SetNodeSignKey(nu, key)
	}
	if len(changes) == 0 {
		return nil
	}

	base := s.Current()
	policies := clonePolicies(base.Policies)
	endpoints := cloneEndpoints(base.Endpoints)
	routes := cloneRoutes(base.Routes)
	revokedRoutes := cloneUintMap(base.RevokedRoutes)
	revokedEndpoints := cloneUintMap(base.RevokedEndpoints)
	grantEpochs := cloneUintMap(base.GrantEpochs)
	blockedRoutes := cloneStringMap(base.BlockedRoutes)

	type postCancel struct {
		kind       string
		id         string
		version    uint64
		policyID   string
		resourceID string
		subjectKey string
	}
	var cancels []postCancel

	curRev := base.Revision
	for _, chg := range changes {
		if chg.Revision <= curRev {
			// 重复投递：幂等跳过，不复活任何已撤销墓碑。
			continue
		}
		if chg.Revision != curRev+1 {
			// 检测到缺口！先在当前表上阻断受影响路由/对象，再强制全量快照重同步。
			s.blockOnGap(chg)
			return fmt.Errorf("%w: have=%d got=%d", ErrRevisionGap, curRev, chg.Revision)
		}

		switch chg.Kind {
		case "policy_upserted":
			if rawPol, ok := chg.Payload["policy"]; ok {
				var pol PolicyEntry
				if remarshal(rawPol, &pol) == nil && pol.ID != "" {
					if existing := policies[pol.ID]; existing == nil || pol.Version >= existing.Version {
						policies[pol.ID] = &pol
						if !pol.Enabled {
							cancels = append(cancels, postCancel{kind: "policy", policyID: pol.ID, version: 0})
						} else {
							cancels = append(cancels, postCancel{kind: "policy", policyID: pol.ID, version: pol.Version})
						}
					}
				}
			}
			if rawEp, ok := chg.Payload["endpoint"]; ok {
				var ep EndpointEntry
				if remarshal(rawEp, &ep) == nil && ep.ID != "" {
					if ep.Generation > revokedEndpoints[ep.ID] {
						endpoints[ep.ID] = &ep
					}
				}
			}

		case "policy_disabled":
			polID := chg.ObjectID
			if rawPol, ok := chg.Payload["policy"]; ok {
				var pol PolicyEntry
				if remarshal(rawPol, &pol) == nil && pol.ID != "" {
					pol.Enabled = false
					policies[pol.ID] = &pol
					polID = pol.ID
				}
			} else if existing := policies[polID]; existing != nil {
				cp := *existing
				cp.Enabled = false
				policies[polID] = &cp
			}
			for rid, rt := range routes {
				if rt.PolicyID == polID {
					if rt.Version > revokedRoutes[rid] {
						revokedRoutes[rid] = rt.Version
					}
					delete(routes, rid)
					cancels = append(cancels, postCancel{kind: "route", id: rid, version: rt.Version})
				}
			}
			cancels = append(cancels, postCancel{kind: "policy", policyID: polID, version: 0})

		case "endpoint_invalidated":
			epID := chg.ObjectID
			gen := chg.ObjectVersion
			if rawEp, ok := chg.Payload["endpoint"]; ok {
				var ep EndpointEntry
				if remarshal(rawEp, &ep) == nil && ep.ID != "" {
					epID = ep.ID
					if ep.Generation > gen {
						gen = ep.Generation
					}
					endpoints[ep.ID] = &ep
				}
			}
			if gen > revokedEndpoints[epID] {
				revokedEndpoints[epID] = gen
			}
			for rid, rt := range routes {
				if rt.EndpointID == epID && rt.EndpointGeneration <= gen {
					if rt.Version > revokedRoutes[rid] {
						revokedRoutes[rid] = rt.Version
					}
					delete(routes, rid)
					cancels = append(cancels, postCancel{kind: "route", id: rid, version: rt.Version})
				}
			}
			cancels = append(cancels, postCancel{kind: "endpoint", id: epID, version: gen})

		case "route_upserted":
			if rawEp, ok := chg.Payload["endpoint"]; ok {
				var ep EndpointEntry
				if remarshal(rawEp, &ep) == nil && ep.ID != "" {
					if ep.RevokedAt != nil {
						if ep.Generation > revokedEndpoints[ep.ID] {
							revokedEndpoints[ep.ID] = ep.Generation
						}
					} else if ep.Generation > revokedEndpoints[ep.ID] {
						endpoints[ep.ID] = &ep
					}
				}
			}
			if rawPol, ok := chg.Payload["policy"]; ok {
				var pol PolicyEntry
				if remarshal(rawPol, &pol) == nil && pol.ID != "" {
					if existing := policies[pol.ID]; existing == nil || pol.Version >= existing.Version {
						policies[pol.ID] = &pol
					}
				}
			}
			if rawRt, ok := chg.Payload["route"]; ok {
				var rt RouteEntry
				if remarshal(rawRt, &rt) == nil && rt.ID != "" {
					// 绝不复活版本 <= 墓碑或指向已撤销端点世代的路由！
					if rt.Version <= revokedRoutes[rt.ID] || rt.EndpointGeneration <= revokedEndpoints[rt.EndpointID] {
						break
					}
					if existing := routes[rt.ID]; existing != nil && rt.Version > existing.Version {
						revokedRoutes[rt.ID] = existing.Version
						cancels = append(cancels, postCancel{kind: "route", id: rt.ID, version: existing.Version})
					}
					if rt.State == "active" || rt.State == "pending" {
						// 当 Panel 仅在副本 ACK 后推进修订号把 pending -> active 时，保持其 active。
						if rt.State == "pending" {
							rt.State = "active"
						}
						routes[rt.ID] = &rt
						delete(blockedRoutes, rt.ID)
					} else {
						if rt.Version > revokedRoutes[rt.ID] {
							revokedRoutes[rt.ID] = rt.Version
						}
						delete(routes, rt.ID)
						cancels = append(cancels, postCancel{kind: "route", id: rt.ID, version: rt.Version})
					}
				}
			}

		case "route_revoked", "route_expired":
			rid := chg.ObjectID
			ver := chg.ObjectVersion
			if rawID, ok := chg.Payload["route_id"].(string); ok && rawID != "" {
				rid = rawID
			}
			if vFloat, ok := chg.Payload["version"].(float64); ok && uint64(vFloat) > ver {
				ver = uint64(vFloat)
			}
			if ver == 0 {
				if existing := routes[rid]; existing != nil {
					ver = existing.Version
				}
			}
			if ver > revokedRoutes[rid] {
				revokedRoutes[rid] = ver
			}
			if existing := routes[rid]; existing != nil && (ver == 0 || existing.Version <= ver) {
				delete(routes, rid)
			}
			cancels = append(cancels, postCancel{kind: "route", id: rid, version: ver})

		case "grant_revoked":
			if rawGE, ok := chg.Payload["grant_epoch"]; ok {
				var ge GrantEpochEntry
				if remarshal(rawGE, &ge) == nil && ge.PolicyID != "" {
					k := grantEpochMapKey(ge.PolicyID, ge.ResourceID, ge.SubjectKey)
					if ge.Epoch > grantEpochs[k] {
						grantEpochs[k] = ge.Epoch
					}
					cancels = append(cancels, postCancel{
						kind:       "grant",
						policyID:   ge.PolicyID,
						resourceID: ge.ResourceID,
						subjectKey: ge.SubjectKey,
						version:    ge.Epoch,
					})
				}
			}
		}

		curRev = chg.Revision
	}

	// 第 1 步：先原子装填更新后的路由/授权世代快照，再取消流，阻断竞态重连。
	next := &Snapshot{
		Revision:         curRev,
		Policies:         policies,
		Endpoints:        endpoints,
		Routes:           routes,
		RevokedRoutes:    revokedRoutes,
		RevokedEndpoints: revokedEndpoints,
		GrantEpochs:      grantEpochs,
		BlockedRoutes:    blockedRoutes,
		Matcher:          NewMatcher(routes, policies, endpoints, blockedRoutes),
	}
	s.current.Store(next)

	// 第 2 步：取消受影响的在途流并通知会话缓存驱逐钩子。
	for _, c := range cancels {
		switch c.kind {
		case "route":
			if s.Streams != nil {
				s.Streams.CancelByRoute(c.id, c.version)
			}
			if s.OnRouteRevoked != nil {
				s.OnRouteRevoked(c.id, c.version)
			}
		case "endpoint":
			if s.Streams != nil {
				s.Streams.CancelByEndpoint(c.id, c.version)
			}
		case "policy":
			if s.Streams != nil {
				s.Streams.CancelByPolicy(c.policyID, c.version)
			}
		case "grant":
			if s.Streams != nil {
				s.Streams.CancelByGrant(c.policyID, c.resourceID, c.subjectKey, c.version)
			}
			if s.OnGrantRevoked != nil {
				s.OnGrantRevoked(c.policyID, c.resourceID, c.subjectKey, c.version)
			}
		}
	}

	return nil
}

// blockOnGap 在检测到修订缺口时把受影响对象标记为 revision_gap 阻断（Matcher 拒绝其流量）。
func (s *StateStore) blockOnGap(chg ChangeRecord) {
	base := s.Current()
	blocked := cloneStringMap(base.BlockedRoutes)
	if chg.ObjectID != "" {
		blocked[chg.ObjectID] = "revision_gap"
	}
	if rawID, ok := chg.Payload["route_id"].(string); ok && rawID != "" {
		blocked[rawID] = "revision_gap"
	}
	next := &Snapshot{
		Revision:         base.Revision,
		Policies:         base.Policies,
		Endpoints:        base.Endpoints,
		Routes:           base.Routes,
		RevokedRoutes:    base.RevokedRoutes,
		RevokedEndpoints: base.RevokedEndpoints,
		GrantEpochs:      base.GrantEpochs,
		BlockedRoutes:    blocked,
		Matcher:          NewMatcher(base.Routes, base.Policies, base.Endpoints, blocked),
	}
	s.current.Store(next)
}

// LoadSnapshot 从 Panel 拉取全部一致快照页，一次性装填完整表并 ACK 修订号。
func (s *StateStore) LoadSnapshot(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.loadSnapshotLocked(ctx)
}

// loadSnapshotLocked 分页拉取快照；快照过期（410）时最多重试一次，仍失败则标记中断。
func (s *StateStore) loadSnapshotLocked(ctx context.Context) error {
	if s.PanelURL == "" || s.InternalSecret == "" {
		s.MarkOutage()
		return errors.New("panel internal URL or gateway secret not configured")
	}

	for attempt := 0; attempt < 2; attempt++ {
		var combined SnapshotPayload
		combined.NodeSignKeys = make(map[string]string)
		page := 1
		snapshotID := ""
		expired := false

		for {
			q := url.Values{}
			q.Set("page", strconv.Itoa(page))
			q.Set("page_size", strconv.Itoa(snapshotPageSize))
			if snapshotID != "" {
				q.Set("snapshot_id", snapshotID)
			}
			path := "/api/plugins/gateway/internal/snapshot"
			statusCode, dataBytes, err := s.doInternalRequest(ctx, http.MethodGet, path, q.Encode(), nil)
			if err != nil {
				s.MarkOutage()
				return err
			}
			if statusCode == http.StatusGone && snapshotID != "" {
				expired = true
				break
			}
			if statusCode != http.StatusOK {
				s.MarkOutage()
				return fmt.Errorf("snapshot HTTP %d", statusCode)
			}

			var pageData SnapshotPayload
			if err := json.Unmarshal(dataBytes, &pageData); err != nil {
				s.MarkOutage()
				return fmt.Errorf("decode snapshot page: %w", err)
			}
			if page == 1 {
				snapshotID = pageData.SnapshotID
				combined.SnapshotID = pageData.SnapshotID
				combined.Revision = pageData.Revision
				combined.Policies = append(combined.Policies, pageData.Policies...)
				combined.Endpoints = append(combined.Endpoints, pageData.Endpoints...)
				combined.RevokedGenerations = append(combined.RevokedGenerations, pageData.RevokedGenerations...)
				combined.GrantEpochs = append(combined.GrantEpochs, pageData.GrantEpochs...)
			}
			for i := range pageData.Routes {
				if pageData.Routes[i].State == "pending" {
					pageData.Routes[i].State = "active"
				}
			}
			combined.Routes = append(combined.Routes, pageData.Routes...)
			for k, v := range pageData.NodeSignKeys {
				combined.NodeSignKeys[k] = v
			}

			if !pageData.HasMore || page >= pageData.TotalPages || pageData.TotalPages <= 1 {
				break
			}
			page++
		}

		if expired {
			continue
		}

		now := time.Now().UTC()
		snap := s.InstallSnapshot(combined, now)
		_ = s.sendAckLocked(ctx, snap.Revision, nil)
		return nil
	}

	s.MarkOutage()
	return ErrSnapshotExpired
}

// SyncOnce 拉取当前修订号之后的增量变更（410 或缺口时回退 LoadSnapshot）并 ACK。
func (s *StateStore) SyncOnce(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	if !s.Health().Ready {
		return s.loadSnapshotLocked(ctx)
	}

	for {
		after := s.Current().Revision
		q := url.Values{}
		q.Set("after", strconv.FormatUint(after, 10))
		q.Set("limit", "500")
		statusCode, dataBytes, err := s.doInternalRequest(
			ctx,
			http.MethodGet,
			"/api/plugins/gateway/internal/changes",
			q.Encode(),
			nil,
		)
		if err != nil {
			s.MarkOutage()
			return err
		}
		if statusCode == http.StatusGone {
			return s.loadSnapshotLocked(ctx)
		}
		if statusCode != http.StatusOK {
			s.MarkOutage()
			return fmt.Errorf("changes HTTP %d", statusCode)
		}

		var resp struct {
			After        uint64            `json:"after"`
			NextAfter    uint64            `json:"next_after"`
			HasMore      bool              `json:"has_more"`
			Changes      []ChangeRecord    `json:"changes"`
			NodeSignKeys map[string]string `json:"node_sign_keys"`
		}
		if err := json.Unmarshal(dataBytes, &resp); err != nil {
			s.MarkOutage()
			return fmt.Errorf("decode changes: %w", err)
		}

		if err := s.ApplyBatch(resp.Changes, resp.NodeSignKeys); err != nil {
			if errors.Is(err, ErrRevisionGap) {
				return s.loadSnapshotLocked(ctx)
			}
			s.MarkOutage()
			return err
		}

		s.MarkHealthy(time.Now().UTC())
		if err := s.sendAckLocked(ctx, s.Current().Revision, nil); err != nil {
			slog.Warn("gateway serviceproxy ack returned warning", "error", err)
		}

		if !resp.HasMore || len(resp.Changes) == 0 {
			return nil
		}
	}
}

// StartSyncLoop 运行初始快照同步、周期对账与 Redis Pub/Sub 唤醒处理。
func (s *StateStore) StartSyncLoop(ctx context.Context) {
	if err := s.LoadSnapshot(ctx); err != nil {
		slog.Warn("initial serviceproxy snapshot sync failed; replica stays unready until sync succeeds", "error", err)
	}

	wakeCh := make(chan struct{}, 1)
	if s.Redis != nil {
		go func() {
			for {
				if ctx.Err() != nil {
					return
				}
				sub := s.Redis.Subscribe(ctx, RedisChannelServiceProxyNotify)
				ch := sub.Channel()
			readLoop:
				for {
					select {
					case <-ctx.Done():
						_ = sub.Close()
						return
					case _, ok := <-ch:
						if !ok {
							break readLoop
						}
						select {
						case wakeCh <- struct{}{}:
						default:
						}
					}
				}
				_ = sub.Close()
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}()
	}

	ticker := time.NewTicker(s.SyncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-wakeCh:
			if err := s.SyncOnce(ctx); err != nil {
				slog.Warn("serviceproxy wakeup sync failed", "error", err)
			}
		case <-ticker.C:
			if err := s.SyncOnce(ctx); err != nil {
				slog.Warn("serviceproxy periodic sync failed", "error", err)
			}
		}
	}
}

// sendAckLocked 向 Panel ACK 已应用修订号（携带 gateway_id/boot_id/errors）。
func (s *StateStore) sendAckLocked(ctx context.Context, appliedRev uint64, errs []string) error {
	if errs == nil {
		errs = []string{}
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"gateway_id":       s.GatewayID,
		"boot_id":          s.BootID,
		"applied_revision": appliedRev,
		"errors":           errs,
	})
	if err != nil {
		return err
	}
	statusCode, _, err := s.doInternalRequest(
		ctx,
		http.MethodPost,
		"/api/plugins/gateway/internal/ack",
		"",
		bodyBytes,
	)
	if err != nil {
		return err
	}
	if statusCode < 200 || statusCode >= 300 {
		return fmt.Errorf("ack HTTP %d", statusCode)
	}
	return nil
}

// ComputeInternalSignature 匹配 Panel 的 compute_gateway_internal_signature HMAC-SHA256 证明。
func ComputeInternalSignature(secret, method, path, gatewayID, bootID string, tsSec int64) string {
	canonical := fmt.Sprintf("%s:%s:%s:%s:%d", strings.ToUpper(method), path, gatewayID, bootID, tsSec)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// doInternalRequest 执行带 HMAC 签名头的 Panel 内部请求，解析统一响应包裹。
func (s *StateStore) doInternalRequest(
	ctx context.Context,
	method, path, rawQuery string,
	body []byte,
) (int, json.RawMessage, error) {
	fullURL := s.PanelURL + path
	if rawQuery != "" {
		fullURL += "?" + rawQuery
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	tsSec := time.Now().Unix()
	sig := ComputeInternalSignature(s.InternalSecret, method, path, s.GatewayID, s.BootID, tsSec)
	req.Header.Set("X-Tenon-Gateway-Secret", s.InternalSecret)
	req.Header.Set("X-Tenon-Gateway-Id", s.GatewayID)
	req.Header.Set("X-Tenon-Gateway-Boot-Id", s.BootID)
	req.Header.Set("X-Tenon-Gateway-Ts", strconv.FormatInt(tsSec, 10))
	req.Header.Set("X-Tenon-Gateway-Sig", sig)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	var env struct {
		Status int             `json:"status"`
		Code   string          `json:"code"`
		Data   json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(respBytes, &env)
	return resp.StatusCode, env.Data, nil
}

// remarshal 经 JSON 往返把 any 转换为目标类型。
func remarshal(src any, dst any) error {
	raw, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

// clonePolicies 深拷贝策略表；同构的 cloneEndpoints/cloneRoutes/cloneUintMap/cloneStringMap
// 供 ApplyBatch 复制后原位修改。
func clonePolicies(src map[string]*PolicyEntry) map[string]*PolicyEntry {
	out := make(map[string]*PolicyEntry, len(src))
	for k, v := range src {
		if v != nil {
			cp := *v
			out[k] = &cp
		}
	}
	return out
}

func cloneEndpoints(src map[string]*EndpointEntry) map[string]*EndpointEntry {
	out := make(map[string]*EndpointEntry, len(src))
	for k, v := range src {
		if v != nil {
			cp := *v
			out[k] = &cp
		}
	}
	return out
}

func cloneRoutes(src map[string]*RouteEntry) map[string]*RouteEntry {
	out := make(map[string]*RouteEntry, len(src))
	for k, v := range src {
		if v != nil {
			cp := *v
			out[k] = &cp
		}
	}
	return out
}

func cloneUintMap(src map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneStringMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// newRandomUUID 生成随机 UUID v4 字符串。
func newRandomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
