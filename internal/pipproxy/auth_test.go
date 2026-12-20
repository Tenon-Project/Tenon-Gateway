package pipproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// newTestRedis 启动内存 Redis 并返回客户端（v2.41 无 NewT，手动清理）。
func newTestRedis(t *testing.T) (redis.Cmdable, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.NewMiniRedis()
	if err := mr.Start(); err != nil {
		t.Fatalf("启动 miniredis 失败: %v", err)
	}
	t.Cleanup(func() {
		mr.Close()
	})
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = client.Close()
	})
	return client, mr
}

func leaseKey(token string) string {
	digest := sha256.Sum256([]byte(token))
	return LeasePrefix + hex.EncodeToString(digest[:])
}

// TestAuthenticateSessionLeaseHit 校验有效租约命中并返回会话事实。
func TestAuthenticateSessionLeaseHit(t *testing.T) {
	rdb, _ := newTestRedis(t)
	ctx := context.Background()
	if err := rdb.Set(ctx, leaseKey("tok-1"), "session-1", LeaseTTL).Err(); err != nil {
		t.Fatalf("写租约失败: %v", err)
	}
	auth, err := AuthenticateSession(ctx, rdb, "Bearer tok-1")
	if err != nil {
		t.Fatalf("有效租约应通过: %v", err)
	}
	if auth.SessionID != "session-1" {
		t.Fatalf("会话投影不符: %s", auth.SessionID)
	}
}

// TestAuthenticateSessionLeaseMiss 校验无租约令牌拒绝。
func TestAuthenticateSessionLeaseMiss(t *testing.T) {
	rdb, _ := newTestRedis(t)
	if _, err := AuthenticateSession(context.Background(), rdb, "Bearer ghost"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("无租约应拒绝, got %v", err)
	}
}

// TestAuthenticateSessionLeaseExpired 校验过期租约拒绝。
func TestAuthenticateSessionLeaseExpired(t *testing.T) {
	rdb, mr := newTestRedis(t)
	ctx := context.Background()
	if err := rdb.Set(ctx, leaseKey("tok-2"), "session-2", time.Second).Err(); err != nil {
		t.Fatalf("写租约失败: %v", err)
	}
	mr.FastForward(2 * time.Second)
	if _, err := AuthenticateSession(ctx, rdb, "Bearer tok-2"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("过期租约应拒绝, got %v", err)
	}
}

// TestAuthenticateSessionRevokedKeyDeleted 校验撤销（Panel 删键）后拒绝。
func TestAuthenticateSessionRevokedKeyDeleted(t *testing.T) {
	rdb, mr := newTestRedis(t)
	ctx := context.Background()
	_ = rdb.Set(ctx, leaseKey("tok-3"), "session-3", LeaseTTL).Err()
	// Panel 侧 revoke_session 同步删除租约键
	mr.Del(leaseKey("tok-3"))
	if _, err := AuthenticateSession(ctx, rdb, "Bearer tok-3"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("已撤销会话应拒绝, got %v", err)
	}
}

// TestAuthenticateSessionHeaderForms 校验头形态：无 Bearer 前缀、空值拒绝。
func TestAuthenticateSessionHeaderForms(t *testing.T) {
	rdb, _ := newTestRedis(t)
	ctx := context.Background()
	for _, header := range []string{"", "Bearer ", "tok-raw"} {
		if _, err := AuthenticateSession(ctx, rdb, header); !errors.Is(err, ErrNoSession) {
			t.Fatalf("头 %q 应拒绝, got %v", header, err)
		}
	}
}

// TestAuthenticateSessionRedisFailureFailClosed 校验 Redis 故障时拒绝。
func TestAuthenticateSessionRedisFailureFailClosed(t *testing.T) {
	rdb, mr := newTestRedis(t)
	_ = rdb.Set(context.Background(), leaseKey("tok-4"), "session-4", LeaseTTL).Err()
	mr.SetError("redis down")
	if _, err := AuthenticateSession(context.Background(), rdb, "Bearer tok-4"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("Redis 故障应 fail-closed, got %v", err)
	}
}
