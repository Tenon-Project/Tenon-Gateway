// 跨副本 relay 的会话作用域传递：把已授权的会话范围（主体、授权世代、过期时间）
// 经对端 mTLS RPC 的 metadata 传递，不含任何凭据或会话 ID。
package serviceproxy

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/metadata"
)

const (
	// relay 会话作用域 metadata 头：仅在对端认证 RPC 内部传递。
	relaySubjectHeader       = "x-tenon-relay-subject"
	relayUserEpochHeader     = "x-tenon-relay-user-epoch"
	relayWildcardEpochHeader = "x-tenon-relay-wildcard-epoch"
	relayExpiryHeader        = "x-tenon-relay-session-expiry-ms"
)

// relaySessionMetadata 把已授权的会话作用域只在对端认证 RPC 内传递；
// 不包含任何凭据或会话 ID。
func relaySessionMetadata(session *SessionRecord) (metadata.MD, error) {
	if session == nil {
		return nil, errors.New("relay session absent")
	}
	expiry := int64(0)
	if !session.ExpiresAt.IsZero() {
		expiry = session.ExpiresAt.UnixMilli()
	}
	return metadata.Pairs(relaySubjectHeader, session.SubjectKey,
		relayUserEpochHeader, strconv.FormatUint(session.UserGrantEpoch, 10),
		relayWildcardEpochHeader, strconv.FormatUint(session.WildcardGrantEpoch, 10),
		relayExpiryHeader, strconv.FormatInt(expiry, 10)), nil
}

// readRelaySession 从入站 metadata 还原会话作用域：严格校验主体格式、授权世代
// 与过期时间；非 public 会话必须有有限过期，且不得超过 MaxSessionTTLSeconds + 5s。
func readRelaySession(ctx context.Context, now time.Time) (*SessionRecord, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, errors.New("relay metadata absent")
	}
	one := func(k string) string {
		v := md.Get(k)
		if len(v) != 1 {
			return ""
		}
		return v[0]
	}
	subject := one(relaySubjectHeader)
	if subject != "public" {
		if !strings.HasPrefix(subject, "user:") {
			return nil, errors.New("invalid relay subject")
		}
		raw := strings.TrimPrefix(subject, "user:")
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 || raw != strconv.FormatInt(id, 10) {
			return nil, errors.New("invalid relay user subject")
		}
	}
	user, err := strconv.ParseUint(one(relayUserEpochHeader), 10, 64)
	if err != nil || user < 1 {
		return nil, errors.New("invalid relay user epoch")
	}
	wildcard, err := strconv.ParseUint(one(relayWildcardEpochHeader), 10, 64)
	if err != nil || wildcard < 1 {
		return nil, errors.New("invalid relay wildcard epoch")
	}
	ms, err := strconv.ParseInt(one(relayExpiryHeader), 10, 64)
	if err != nil || ms < 0 {
		return nil, errors.New("invalid relay session expiry")
	}
	session := &SessionRecord{SubjectKey: subject, UserGrantEpoch: user, WildcardGrantEpoch: wildcard}
	if ms != 0 {
		session.ExpiresAt = time.UnixMilli(ms)
		if !now.Before(session.ExpiresAt) {
			return nil, errors.New("expired relay session")
		}
	}
	if subject != "public" && (ms == 0 || session.ExpiresAt.After(now.Add((MaxSessionTTLSeconds+5)*time.Second))) {
		return nil, errors.New("unbounded relay session")
	}
	return session, nil
}

// validSessionForRoute 校验会话作用域与路由访问模式、授权世代下限匹配。
func validSessionForRoute(snap *Snapshot, route *RouteEntry, policy *PolicyEntry, session *SessionRecord) bool {
	if snap == nil || route == nil || policy == nil || session == nil {
		return false
	}
	if route.Access == "public" {
		if session.SubjectKey != "public" || !policy.AllowPublic {
			return false
		}
	} else if session.SubjectKey == "public" || session.SubjectKey == "" {
		return false
	}
	user, wildcard := snap.MinGrantEpoch(policy.ID, route.ResourceID, session.SubjectKey)
	return session.UserGrantEpoch >= user && session.WildcardGrantEpoch >= wildcard
}
