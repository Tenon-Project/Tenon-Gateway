// 服务代理的活跃流登记与配额：全局/插件/节点三级并发限额，按路由、端点、
// 策略、授权作用域索引以支持定向撤销。
package serviceproxy

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrGlobalStreamQuotaExceeded 网关全局流配额已满。
	ErrGlobalStreamQuotaExceeded = errors.New("gateway global stream quota exceeded")
	// ErrPluginStreamQuotaExceeded 单插件流配额已满。
	ErrPluginStreamQuotaExceeded = errors.New("plugin stream quota exceeded")
	// ErrNodeStreamQuotaExceeded 单节点流配额已满。
	ErrNodeStreamQuotaExceeded = errors.New("node stream quota exceeded")
)

// StreamRegistration 描述一条活跃代理 HTTP/SSE/WebSocket 流的不可变身份。
type StreamRegistration struct {
	RequestID          string
	OwnerPluginID      string
	PolicyID           string
	PolicyVersion      uint64
	ResourceID         string
	RouteID            string
	RouteVersion       uint64
	EndpointID         string
	EndpointGeneration uint64
	NodeUUID           string
	SubjectKey         string // 如 "user:42" 或 "public"
	UserGrantEpoch     uint64
	WildcardGrantEpoch uint64
	SessionExpiresAt   time.Time
	Cancel             context.CancelFunc
}

// StreamHandle 在关闭时释放流配额并注销活跃流。
type StreamHandle struct {
	id       uint64
	reg      StreamRegistration
	registry *StreamRegistry
	once     sync.Once
}

// Release 幂等地从所有取消索引中移除流并归还配额。
func (h *StreamHandle) Release() {
	if h == nil || h.registry == nil {
		return
	}
	h.once.Do(func() {
		h.registry.unregister(h.id, h.reg)
	})
}

// StreamLimits 配置进程级、单插件与单节点的并发流上限。
type StreamLimits struct {
	MaxGlobal int
	MaxPlugin int
	MaxNode   int
}

// StreamRegistry 索引活跃代理流，支持 O(k) 定向撤销与配额执行。
type StreamRegistry struct {
	limits StreamLimits
	seq    atomic.Uint64

	mu             sync.Mutex
	byID           map[uint64]StreamRegistration
	byRoute        map[string]map[uint64]struct{}
	byEndpoint     map[string]map[uint64]struct{}
	byGrantScope   map[string]map[uint64]struct{} // "policyID|resourceID" -> stream IDs
	byPolicyScope  map[string]map[uint64]struct{} // "policyID" -> stream IDs
	pluginInflight map[string]int
	nodeInflight   map[string]int
}

// NewStreamRegistry 创建带安全默认限额的活跃流登记表。
func NewStreamRegistry(limits StreamLimits) *StreamRegistry {
	if limits.MaxGlobal <= 0 {
		limits.MaxGlobal = 1024
	}
	if limits.MaxPlugin <= 0 {
		limits.MaxPlugin = 128
	}
	if limits.MaxNode <= 0 {
		limits.MaxNode = 64
	}
	return &StreamRegistry{
		limits:         limits,
		byID:           make(map[uint64]StreamRegistration),
		byRoute:        make(map[string]map[uint64]struct{}),
		byEndpoint:     make(map[string]map[uint64]struct{}),
		byGrantScope:   make(map[string]map[uint64]struct{}),
		byPolicyScope:  make(map[string]map[uint64]struct{}),
		pluginInflight: make(map[string]int),
		nodeInflight:   make(map[string]int),
	}
}

// grantScopeKey 拼接授权作用域索引键（policyID|resourceID）。
func grantScopeKey(policyID, resourceID string) string {
	return policyID + "|" + resourceID
}

// ActiveCount 返回本网关副本在途流总数。
func (r *StreamRegistry) ActiveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byID)
}

// ActiveForRoute 返回当前绑定到 routeID 的活跃流数。
func (r *StreamRegistry) ActiveForRoute(routeID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byRoute[routeID])
}

// Register 预留并发配额并登记流以支持定向取消。
func (r *StreamRegistry) Register(reg StreamRegistration) (*StreamHandle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.byID) >= r.limits.MaxGlobal {
		return nil, ErrGlobalStreamQuotaExceeded
	}
	if reg.OwnerPluginID != "" && r.pluginInflight[reg.OwnerPluginID] >= r.limits.MaxPlugin {
		return nil, ErrPluginStreamQuotaExceeded
	}
	if reg.NodeUUID != "" && r.nodeInflight[reg.NodeUUID] >= r.limits.MaxNode {
		return nil, ErrNodeStreamQuotaExceeded
	}

	id := r.seq.Add(1)
	r.byID[id] = reg
	if reg.OwnerPluginID != "" {
		r.pluginInflight[reg.OwnerPluginID]++
	}
	if reg.NodeUUID != "" {
		r.nodeInflight[reg.NodeUUID]++
	}

	addIndex(r.byRoute, reg.RouteID, id)
	addIndex(r.byEndpoint, reg.EndpointID, id)
	addIndex(r.byGrantScope, grantScopeKey(reg.PolicyID, reg.ResourceID), id)
	addIndex(r.byPolicyScope, reg.PolicyID, id)

	return &StreamHandle{
		id:       id,
		reg:      reg,
		registry: r,
	}, nil
}

// unregister 从全部索引移除流并归还插件/节点配额；流不存在时直接返回。
func (r *StreamRegistry) unregister(id uint64, reg StreamRegistration) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.byID[id]; !exists {
		return
	}
	delete(r.byID, id)

	if reg.OwnerPluginID != "" {
		cur := r.pluginInflight[reg.OwnerPluginID]
		if cur <= 1 {
			delete(r.pluginInflight, reg.OwnerPluginID)
		} else {
			r.pluginInflight[reg.OwnerPluginID] = cur - 1
		}
	}
	if reg.NodeUUID != "" {
		cur := r.nodeInflight[reg.NodeUUID]
		if cur <= 1 {
			delete(r.nodeInflight, reg.NodeUUID)
		} else {
			r.nodeInflight[reg.NodeUUID] = cur - 1
		}
	}

	removeIndex(r.byRoute, reg.RouteID, id)
	removeIndex(r.byEndpoint, reg.EndpointID, id)
	removeIndex(r.byGrantScope, grantScopeKey(reg.PolicyID, reg.ResourceID), id)
	removeIndex(r.byPolicyScope, reg.PolicyID, id)
}

// CancelByRoute 取消 routeID 上 RouteVersion <= maxVersion 的全部活跃流（maxVersion == 0 时取消全部）。
func (r *StreamRegistry) CancelByRoute(routeID string, maxVersion uint64) int {
	var cancels []context.CancelFunc
	r.mu.Lock()
	for id := range r.byRoute[routeID] {
		reg, ok := r.byID[id]
		if !ok {
			continue
		}
		if maxVersion == 0 || reg.RouteVersion <= maxVersion {
			if reg.Cancel != nil {
				cancels = append(cancels, reg.Cancel)
			}
		}
	}
	r.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

// CancelByEndpoint 取消绑定到 endpointID 且 EndpointGeneration <= maxGeneration 的全部活跃流（0 表示全部）。
func (r *StreamRegistry) CancelByEndpoint(endpointID string, maxGeneration uint64) int {
	var cancels []context.CancelFunc
	r.mu.Lock()
	for id := range r.byEndpoint[endpointID] {
		reg, ok := r.byID[id]
		if !ok {
			continue
		}
		if maxGeneration == 0 || reg.EndpointGeneration <= maxGeneration {
			if reg.Cancel != nil {
				cancels = append(cancels, reg.Cancel)
			}
		}
	}
	r.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

// CancelByPolicy 取消 policyID 上 PolicyVersion < minValidPolicyVersion 的全部活跃流（0 表示全部）。
func (r *StreamRegistry) CancelByPolicy(policyID string, minValidPolicyVersion uint64) int {
	var cancels []context.CancelFunc
	r.mu.Lock()
	for id := range r.byPolicyScope[policyID] {
		reg, ok := r.byID[id]
		if !ok {
			continue
		}
		if minValidPolicyVersion == 0 || reg.PolicyVersion < minValidPolicyVersion {
			if reg.Cancel != nil {
				cancels = append(cancels, reg.Cancel)
			}
		}
	}
	r.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

// CancelByGrant 取消 (policyID, resourceID, subjectKey) 匹配且授权世代低于 newMinEpoch 的活跃流；
// 支持 resourceID == "*"（整个策略）与 subjectKey == "*"（资源上全部用户）。
func (r *StreamRegistry) CancelByGrant(policyID, resourceID, subjectKey string, newMinEpoch uint64) int {
	var cancels []context.CancelFunc
	r.mu.Lock()
	var candidateIDs map[uint64]struct{}
	if resourceID == "*" {
		candidateIDs = r.byPolicyScope[policyID]
	} else {
		candidateIDs = r.byGrantScope[grantScopeKey(policyID, resourceID)]
	}
	for id := range candidateIDs {
		reg, ok := r.byID[id]
		if !ok {
			continue
		}
		if subjectKey == "*" {
			if reg.WildcardGrantEpoch < newMinEpoch && reg.Cancel != nil {
				cancels = append(cancels, reg.Cancel)
			}
		} else if reg.SubjectKey == subjectKey {
			if reg.UserGrantEpoch < newMinEpoch && reg.Cancel != nil {
				cancels = append(cancels, reg.Cancel)
			}
		}
	}
	r.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

// CancelByUserID 取消属于 userID 的全部策略下的活跃流。
func (r *StreamRegistry) CancelByUserID(userID int64) int {
	targetSubject := "user:" + strconv.FormatInt(userID, 10)
	var cancels []context.CancelFunc
	r.mu.Lock()
	for _, reg := range r.byID {
		if reg.SubjectKey == targetSubject && reg.Cancel != nil {
			cancels = append(cancels, reg.Cancel)
		}
	}
	r.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

// addIndex 把流 ID 加入索引；空键跳过。
func addIndex(idx map[string]map[uint64]struct{}, key string, id uint64) {
	if key == "" {
		return
	}
	set := idx[key]
	if set == nil {
		set = make(map[uint64]struct{})
		idx[key] = set
	}
	set[id] = struct{}{}
}

// removeIndex 从索引移除流 ID；集合清空时删除键。
func removeIndex(idx map[string]map[uint64]struct{}, key string, id uint64) {
	if key == "" {
		return
	}
	set := idx[key]
	if set == nil {
		return
	}
	delete(set, id)
	if len(set) == 0 {
		delete(idx, key)
	}
}

// registrations 快照有界数量的存活登记。先对状态快照复查、再取消，避免锁递归。
func (r *StreamRegistry) registrations() []StreamRegistration {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]StreamRegistration, 0, len(r.byID))
	for _, reg := range r.byID {
		out = append(out, reg)
	}
	return out
}
