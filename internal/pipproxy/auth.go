// Package pipproxy 的网关侧会话鉴权：pip 任务会话令牌的逐请求校验。
//
// T04 契约：网关对每次索引和文件请求校验 Django 签发的短时授权与
// 撤销状态。会话事实在 Django 侧数据库，网关只读共享 Redis 的租约
// 视图（pip_session:lease:<sha256(token)> → session_id）；租约缺失
// 时拒绝并要求执行端经稳定入口重新走 Panel 校验路径，网关不直连
// 业务数据库。令牌只在 Authorization 头出现，不落日志。
package pipproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// LeasePrefix 与 Panel 侧 sessions._REDIS_PREFIX 保持一致。
const LeasePrefix = "pip_session:lease:"

// LeaseTTL 是租约视图的剩余有效期（与 Panel 侧 SESSION_LEASE_SECONDS 对齐）。
const LeaseTTL = 300 * time.Second

// ErrNoSession 表示令牌无有效租约（缺失/过期/已撤销）。
var ErrNoSession = errors.New("pip session lease not found or expired")

// SessionAuth 是一次通过校验的会话事实投影。
type SessionAuth struct {
	SessionID string
}

// AuthenticateSession 校验请求头里的 pip 会话令牌。
//
// 网关只依据租约视图判定：租约存在即会话近期被 Panel 确认过且未撤销
// （Panel 侧撤销时同步删除租约键）。Redis 故障时拒绝（fail-closed），
// 不降级为任何形式的无鉴权放行。
func AuthenticateSession(ctx context.Context, rdb redis.Cmdable, authorization string) (*SessionAuth, error) {
	token := strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	if token == "" || token == authorization && !strings.HasPrefix(authorization, "Bearer ") {
		return nil, ErrNoSession
	}
	digest := sha256.Sum256([]byte(token))
	key := LeasePrefix + hex.EncodeToString(digest[:])
	// 单次 GET：Redis 对过期键返回 nil，天然覆盖 TTL 语义
	sessionID, err := rdb.Get(ctx, key).Result()
	if err != nil || sessionID == "" {
		return nil, ErrNoSession
	}
	return &SessionAuth{SessionID: sessionID}, nil
}
