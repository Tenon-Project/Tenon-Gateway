// 服务代理的中断期服务决策：控制面失联时按 deny/grace/until_expiry 三种模式
// 裁决已有请求/会话是否继续放行，并统一处理租约与会话的有限过期。
package serviceproxy

import (
	"strings"
	"time"
)

const (
	// OutageModeDeny 控制面中断期间立即拒绝全部流量。
	OutageModeDeny = "deny"
	// OutageModeGrace 控制面中断期间按宽限窗口（LastHealthySyncAt + GraceSeconds）继续放行。
	OutageModeGrace = "grace"
	// OutageModeUntilExpiry 控制面中断期间只放行存在有限截止时间的流量，取最早截止。
	OutageModeUntilExpiry = "until_expiry"
)

// SyncHealth 描述副本当前的控制面同步状态。
type SyncHealth struct {
	Ready             bool
	InOutage          bool
	LastHealthySyncAt time.Time
}

// OutageDecision 记录流量是否放行，以及有效的截止截止时间（若有界）。
type OutageDecision struct {
	Allowed    bool
	ReasonCode string
	Deadline   time.Time
}

// CanServe 裁决已匹配路由在 `now` 时刻能否继续服务已有请求/会话。
//
// 不变量：
//  1. 从未加载过可信初始快照的副本一律拒绝（重启不重置状态）。
//  2. 路由、端点或会话上的有限过期即使健康也无条件执行。
//  3. 控制面中断期间：
//     - "deny" 立即停止。
//     - "grace" 服务到 LastHealthySyncAt + GraceSeconds，且被更早的有限租约/会话/端点过期封顶。
//     - "until_expiry" 要求 (路由, 端点, 会话) 中至少存在一个有限截止时间，并取最早者。
func CanServe(
	now time.Time,
	route *RouteEntry,
	policy *PolicyEntry,
	endpoint *EndpointEntry,
	session *SessionRecord,
	health SyncHealth,
) OutageDecision {
	if !health.Ready {
		return OutageDecision{Allowed: false, ReasonCode: "replica_not_ready"}
	}
	if route == nil || policy == nil || endpoint == nil {
		return OutageDecision{Allowed: false, ReasonCode: "route_incomplete"}
	}
	if !policy.Enabled {
		return OutageDecision{Allowed: false, ReasonCode: "policy_disabled"}
	}
	if endpoint.RevokedAt != nil {
		return OutageDecision{Allowed: false, ReasonCode: "endpoint_revoked"}
	}
	if route.State != "active" && route.State != "pending" {
		return OutageDecision{Allowed: false, ReasonCode: "route_inactive"}
	}
	if route.State == "pending" {
		return OutageDecision{Allowed: false, ReasonCode: "route_syncing"}
	}

	var earliest time.Time
	considerDeadline := func(ts *time.Time) {
		if ts == nil || ts.IsZero() {
			return
		}
		if earliest.IsZero() || ts.Before(earliest) {
			earliest = *ts
		}
	}

	considerDeadline(route.ExpiresAt)
	considerDeadline(endpoint.ExpiresAt)
	if session != nil && !session.ExpiresAt.IsZero() {
		exp := session.ExpiresAt
		considerDeadline(&exp)
	}

	if !earliest.IsZero() && !now.Before(earliest) {
		return OutageDecision{Allowed: false, ReasonCode: "lease_or_session_expired", Deadline: earliest}
	}

	if !health.InOutage {
		return OutageDecision{Allowed: true, Deadline: earliest}
	}

	mode := strings.ToLower(strings.TrimSpace(policy.OutageMode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(route.OutageMode))
	}

	switch mode {
	case OutageModeGrace:
		graceSec := policy.GraceSeconds
		if graceSec <= 0 {
			graceSec = route.GraceSeconds
		}
		if graceSec <= 0 || health.LastHealthySyncAt.IsZero() {
			return OutageDecision{Allowed: false, ReasonCode: "outage_grace_unavailable"}
		}
		graceDeadline := health.LastHealthySyncAt.Add(time.Duration(graceSec) * time.Second)
		considerDeadline(&graceDeadline)
		if !now.Before(earliest) {
			return OutageDecision{Allowed: false, ReasonCode: "outage_grace_expired", Deadline: earliest}
		}
		return OutageDecision{Allowed: true, Deadline: earliest}

	case OutageModeUntilExpiry:
		if earliest.IsZero() {
			return OutageDecision{Allowed: false, ReasonCode: "outage_requires_finite_expiry"}
		}
		if !now.Before(earliest) {
			return OutageDecision{Allowed: false, ReasonCode: "outage_lease_expired", Deadline: earliest}
		}
		return OutageDecision{Allowed: true, Deadline: earliest}

	case OutageModeDeny:
		fallthrough
	default:
		return OutageDecision{Allowed: false, ReasonCode: "control_plane_outage"}
	}
}
