// Package wsbridge 承载浏览器侧 WebSocket 桥：节点实时遥测订阅与交互终端。
//
// 实时通道（/ws/node/live/）同时挂接本地 LiveHub 与跨网关 Redis 频道；终端
// 通道（/ws/node/terminal/）经 tunnel 反向路由到节点，会话以 asciicast 录制
// 并发布审计事件。两类通道都依赖 Redis 一次性 ws_ticket（Lua 原子消费，
// 重放无效）与 Origin 校验；帧写受截止时间约束，断开与心跳由读循环检测。
package wsbridge

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"tenon/gateway/internal/events"
	"tenon/gateway/internal/telemetry"
	"tenon/gateway/internal/tunnel"
	nodev1 "tenon/gateway/pkg/tenonproto/tenon/node/v1"
)

// Redis 票据键前缀（sm:gw:ws_ticket:）、终端 OpenSession 方法名（签名用）、
// 登录等待超时与单帧大小上限（1MiB）。
const (
	RedisKeyWSTicketPrefix    = "sm:gw:ws_ticket:"
	terminalOpenSessionMethod = "/tenon.node.v1.TerminalService/OpenSession"
	terminalLoginWaitTimeout  = 30 * time.Second
	maxWSMessageBytes         = 1 << 20
)

var (
	uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

	// 原子读取并删除一次性 WebSocket 票据（Lua GET+DEL，杜绝竞态重放）。
	consumeTicketLua = redis.NewScript(`
local val = redis.call('GET', KEYS[1])
if val then
	redis.call('DEL', KEYS[1])
end
return val
`)
)

// TunnelResolver 解析活跃节点会话与反向 gRPC ClientConn。
type TunnelResolver interface {
	GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool)
	ConnectedCount() uint32
}

// WSTicketCommandPolicy 对应 ws_ticket 内嵌的 Django terminal_audit 命令策略。
type WSTicketCommandPolicy struct {
	Enable             bool   `json:"enable"`
	DisableTabKey      bool   `json:"disable_tab_key"`
	WarnCommandList    string `json:"warn_command_list"`
	DangerCommandList  string `json:"danger_command_list"`
	DangerCommandMode  string `json:"danger_command_mode"`
	DisableCommandList string `json:"disable_command_list"`
}

// WSTerminalPreset 对应 ws_ticket 内嵌的 Django 终端预设配置。
type WSTerminalPreset struct {
	Username      string                `json:"username"`
	OsUser        string                `json:"os_user"`
	Shell         string                `json:"shell"`
	Cols          uint32                `json:"cols"`
	Rows          uint32                `json:"rows"`
	CommandPolicy WSTicketCommandPolicy `json:"command_policy"`
	IsSuperuser   bool                  `json:"is_superuser"`
}

// WSTicket 是存储于 sm:gw:ws_ticket:<ticket> 下的一次性票据 JSON 载荷。
type WSTicket struct {
	Kind               string            `json:"kind"` // "terminal" | "live"
	NodeUUID           string            `json:"node_uuid"`
	UserID             int64             `json:"user_id"`
	Username           string            `json:"username"`
	NodeSignKey        string            `json:"node_sign_key"`
	IssuedAt           int64             `json:"issued_at"`
	ExpiresIn          int64             `json:"expires_in"`
	ExpiresAt          int64             `json:"expires_at"`
	ExpiresAtMs        int64             `json:"expires_at_ms"`
	ForbiddenCommands  []string          `json:"forbidden_commands"`
	DisableCommandList string            `json:"disable_command_list"`
	Strict             bool              `json:"strict"`
	Terminal           *WSTerminalPreset `json:"terminal,omitempty"`
}

// Options 配置浏览器 WebSocket 桥服务。TerminalRecordDir 为终端录制目录；
// AllowedOrigins 非空时按严格白名单校验 Origin；Tunnels / LiveHub / Events
// 分别为节点路由、实时帧与审计事件能力。
type Options struct {
	GatewayID         string
	TerminalRecordDir string
	AllowedOrigins    []string
	Redis             redis.UniversalClient
	Tunnels           TunnelResolver
	LiveHub           *telemetry.LiveHub
	Events            *events.Publisher
}

// Server 提供 /healthz、/ws/node/terminal/<uuid>/ 与 /ws/node/live/<uuid>/ 路由。
type Server struct {
	opts     Options
	upgrader websocket.Upgrader
	mux      *http.ServeMux
}

// NewServer 构造配置完成的 wsbridge HTTP/WebSocket 服务（录制目录缺省
// data/terminal_records，升级器挂 checkOrigin）。
func NewServer(opts Options) *Server {
	if opts.TerminalRecordDir == "" {
		opts.TerminalRecordDir = "data/terminal_records"
	}
	s := &Server{
		opts: opts,
		mux:  http.NewServeMux(),
	}
	s.upgrader = websocket.Upgrader{
		ReadBufferSize:  16 * 1024,
		WriteBufferSize: 16 * 1024,
		CheckOrigin:     s.checkOrigin,
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/ws/node/terminal/", s.handleTerminalWS)
	s.mux.HandleFunc("/ws/node/live/", s.handleLiveWS)
	return s
}

// Handler 返回可测试或嵌入 http.Server 的 HTTP 处理器。
func (s *Server) Handler() http.Handler {
	return s.mux
}

// checkOrigin 实施 Origin 校验：配置 AllowedOrigins 时按严格白名单（空
// Origin 拒绝）；未配置时允许同源或 localhost 回环。
func (s *Server) checkOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if len(s.opts.AllowedOrigins) > 0 {
		if origin == "" {
			return false
		}
		for _, allowed := range s.opts.AllowedOrigins {
			if strings.EqualFold(origin, allowed) {
				return true
			}
		}
		return false
	}
	if origin == "" {
		return true
	}
	host := r.Host
	if host == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	if strings.EqualFold(parsed.Host, host) {
		return true
	}
	switch strings.ToLower(parsed.Hostname()) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// handleHealthz 输出健康状态与当前连接节点数（仅 GET/HEAD）。
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var connected uint32
	if s.opts.Tunnels != nil {
		connected = s.opts.Tunnels.ConnectedCount()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"gateway_id":      s.opts.GatewayID,
		"connected_nodes": connected,
	})
}

// extractNodeUUIDFromPath 从路径提取并校验节点 UUID（须为单段且不含多余
// 路径），返回小写规范值。
func extractNodeUUIDFromPath(path, prefix string) (string, bool) {
	if !strings.HasPrefix(path, prefix) {
		return "", false
	}
	rest := strings.Trim(strings.TrimPrefix(path, prefix), "/")
	if rest == "" || strings.Contains(rest, "/") || !uuidRegex.MatchString(rest) {
		return "", false
	}
	return strings.ToLower(rest), true
}

// consumeAndValidateTicket 经 Lua 原子消费一次性票据（GET+DEL，重放无效），
// 校验三重过期语义（ExpiresAtMs / ExpiresAt / IssuedAt+ExpiresIn）、kind 与
// node_uuid 匹配；返回票据、HTTP 状态码与错误信息。
func (s *Server) consumeAndValidateTicket(ctx context.Context, r *http.Request, expectedKind, urlNodeUUID string) (*WSTicket, int, string) {
	if s.opts.Redis == nil {
		return nil, http.StatusServiceUnavailable, "redis unavailable"
	}
	ticketID := strings.TrimSpace(r.URL.Query().Get("ws_ticket"))
	if ticketID == "" {
		ticketID = strings.TrimSpace(r.URL.Query().Get("ticket"))
	}
	if ticketID == "" {
		return nil, http.StatusUnauthorized, "missing ws_ticket"
	}

	raw, err := consumeTicketLua.Run(ctx, s.opts.Redis, []string{RedisKeyWSTicketPrefix + ticketID}).Text()
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil, http.StatusUnauthorized, "invalid or consumed ws_ticket"
	}

	var ticket WSTicket
	if err := json.Unmarshal([]byte(raw), &ticket); err != nil {
		return nil, http.StatusUnauthorized, "malformed ws_ticket payload"
	}

	nowUnix := time.Now().Unix()
	nowMs := time.Now().UnixMilli()
	if ticket.ExpiresAtMs > 0 && nowMs > ticket.ExpiresAtMs {
		return nil, http.StatusUnauthorized, "ws_ticket expired"
	}
	if ticket.ExpiresAt > 0 && nowUnix > ticket.ExpiresAt {
		return nil, http.StatusUnauthorized, "ws_ticket expired"
	}
	if ticket.IssuedAt > 0 && ticket.ExpiresIn > 0 && nowUnix > ticket.IssuedAt+ticket.ExpiresIn {
		return nil, http.StatusUnauthorized, "ws_ticket expired"
	}

	if !strings.EqualFold(strings.TrimSpace(ticket.Kind), expectedKind) {
		return nil, http.StatusForbidden, "ws_ticket kind mismatch"
	}
	if !strings.EqualFold(strings.TrimSpace(ticket.NodeUUID), urlNodeUUID) {
		return nil, http.StatusForbidden, "ws_ticket node_uuid mismatch"
	}

	return &ticket, http.StatusOK, ""
}

// --- 实时遥测 WS（/ws/node/live/<uuid>/） ---

// handleLiveWS 处理实时遥测订阅：票据校验后同时挂接本地 LiveHub 与跨网关
// Redis 频道，先补发初始快照，再以 ping/pong 心跳维持连接。
func (s *Server) handleLiveWS(w http.ResponseWriter, r *http.Request) {
	nodeUUID, ok := extractNodeUUIDFromPath(r.URL.Path, "/ws/node/live/")
	if !ok {
		http.Error(w, "invalid node_uuid", http.StatusBadRequest)
		return
	}

	_, statusCode, errMsg := s.consumeAndValidateTicket(r.Context(), r, "live", nodeUUID)
	if statusCode != http.StatusOK {
		http.Error(w, errMsg, statusCode)
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var localCh <-chan []byte
	var unsubLocal func()
	if s.opts.LiveHub != nil {
		localCh, unsubLocal = s.opts.LiveHub.Subscribe(nodeUUID)
		defer unsubLocal()
	}

	var crossCh chan []byte
	if s.opts.Redis != nil {
		pubsub := s.opts.Redis.Subscribe(ctx, telemetry.RedisChannelLivePrefix+nodeUUID)
		if _, err := pubsub.Receive(ctx); err == nil {
			crossCh = make(chan []byte, 64)
			go s.pumpCrossGatewayLive(ctx, pubsub, crossCh)
		} else {
			_ = pubsub.Close()
		}
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(maxWSMessageBytes)

	// Redis 可用时先发送初始快照帧，保证订阅者立即拿到最新值。
	if s.opts.Redis != nil {
		if rawUsage, err := s.opts.Redis.Get(ctx, telemetry.RedisKeyNodeUsagePrefix+nodeUUID).Bytes(); err == nil && len(rawUsage) > 0 {
			if initFrame, err := json.Marshal(map[string]any{
				"action": "node:update_usage_data",
				"data":   json.RawMessage(rawUsage),
			}); err == nil {
				_ = conn.WriteMessage(websocket.TextMessage, initFrame)
			}
		}
	}

	// 读循环用于检测客户端断开与 pong 心跳（60s 读截止）。
	go func() {
		defer cancel()
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		conn.SetPongHandler(func(string) error {
			return conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		})
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	pingTicker := time.NewTicker(25 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pingTicker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		case frame, open := <-localCh:
			if !open {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
				return
			}
		case frame := <-crossCh:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
				return
			}
		}
	}
}

// pumpCrossGatewayLive 将跨网关 Redis 频道消息解封装为帧泵入 out；缓冲满
// 时丢弃（实时帧允许丢失，不阻塞订阅）。
func (s *Server) pumpCrossGatewayLive(ctx context.Context, pubsub *redis.PubSub, out chan<- []byte) {
	defer pubsub.Close()
	ch := pubsub.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			var env struct {
				OriginGatewayID string          `json:"origin_gateway_id"`
				RedisOnly       bool            `json:"redis_only"`
				Frame           json.RawMessage `json:"frame"`
			}
			if err := json.Unmarshal([]byte(msg.Payload), &env); err != nil {
				continue
			}
			// 跳过本网关产生的消息：已经由 LiveHub 内存路径投递，避免重复。
			if !env.RedisOnly && env.OriginGatewayID != "" && env.OriginGatewayID == s.opts.GatewayID {
				continue
			}
			if len(env.Frame) == 0 {
				continue
			}
			select {
			case out <- []byte(env.Frame):
			default:
			}
		}
	}
}

// --- 交互终端 WS（/ws/node/terminal/<uuid>/） ---

// wsClientEnvelope 是浏览器侧 WS 消息信封（action + data）。
type wsClientEnvelope struct {
	Action string          `json:"action"`
	Data   json.RawMessage `json:"data"`
}

// handleTerminalWS 处理浏览器终端连接：一次性票据校验 → 节点反向隧道查询 →
// 等待首个 terminal:login 帧 → 签名 OpenSession 元数据 → 双向泵送帧。
func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	nodeUUID, ok := extractNodeUUIDFromPath(r.URL.Path, "/ws/node/terminal/")
	if !ok {
		http.Error(w, "invalid node_uuid", http.StatusBadRequest)
		return
	}

	ticket, statusCode, errMsg := s.consumeAndValidateTicket(r.Context(), r, "terminal", nodeUUID)
	if statusCode != http.StatusOK {
		http.Error(w, errMsg, statusCode)
		return
	}

	if s.opts.Tunnels == nil {
		http.Error(w, "tunnel manager unavailable", http.StatusServiceUnavailable)
		return
	}
	sess, revConn, connected := s.opts.Tunnels.GetReverseClientConn(nodeUUID)
	if !connected || revConn == nil {
		http.Error(w, "node tunnel not connected", http.StatusServiceUnavailable)
		return
	}

	wsConn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer wsConn.Close()
	wsConn.SetReadLimit(maxWSMessageBytes)

	sess.AddActiveStreams(1)
	defer sess.AddActiveStreams(-1)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// 先等待浏览器的首个 terminal:login 帧，再打开 TerminalService.OpenSession：
	// 这样首个 TerminalClientFrame 可被确定性序列化并做 HMAC-SHA512 签名。
	firstFrame, initCols, initRows, err := waitForTerminalLogin(wsConn, ticket)
	if err != nil {
		return
	}

	mdPairs := []string{
		"x-tenon-actor-user-id", strconv.FormatInt(ticket.UserID, 10),
		"x-tenon-actor-username", ticket.Username,
	}
	if ticket.NodeSignKey != "" {
		wireBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(firstFrame)
		if err != nil {
			_ = writeWSFrame(wsConn, "terminal:login_failed", map[string]any{"reason": "failed to encode terminal login frame"})
			return
		}
		tsHeader, nonceHeader, hmacHeader, err := signTerminalOpenSessionFrame(ticket.NodeSignKey, wireBytes)
		ticket.NodeSignKey = ""
		if err != nil {
			_ = writeWSFrame(wsConn, "terminal:login_failed", map[string]any{"reason": "failed to sign terminal login frame"})
			return
		}
		mdPairs = append(mdPairs,
			"x-tenon-sign-ts", tsHeader,
			"x-tenon-sign-nonce", nonceHeader,
			"x-tenon-sign-hmac", hmacHeader,
		)
	}
	outCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(mdPairs...))

	termClient := nodev1.NewTerminalServiceClient(revConn)
	grpcStream, err := termClient.OpenSession(outCtx)
	if err != nil {
		_ = writeWSFrame(wsConn, "terminal:login_failed", map[string]any{"reason": "failed to open node terminal stream"})
		return
	}
	if err := grpcStream.Send(firstFrame); err != nil {
		_ = writeWSFrame(wsConn, "terminal:login_failed", map[string]any{"reason": "failed to send terminal login frame"})
		_ = grpcStream.CloseSend()
		return
	}

	guard := compileCommandGuard(ticket)
	session := &terminalSession{
		server:     s,
		ws:         wsConn,
		grpcStream: grpcStream,
		nodeUUID:   nodeUUID,
		ticket:     ticket,
		guard:      guard,
		cols:       initCols,
		rows:       initRows,
	}
	defer session.finalize("client disconnected")

	errCh := make(chan error, 2)
	go func() {
		errCh <- session.pumpNodeToBrowser(ctx)
	}()
	go func() {
		errCh <- session.pumpBrowserToNode(ctx)
	}()

	select {
	case <-ctx.Done():
	case <-errCh:
		cancel()
	}
	_ = grpcStream.CloseSend()
}

// waitForTerminalLogin 在登录超时（30s）内等待首个 terminal:login 帧并构造
// 建会话帧；非 JSON 与非登录帧忽略，terminal:close 视为放弃。
func waitForTerminalLogin(wsConn *websocket.Conn, ticket *WSTicket) (*nodev1.TerminalClientFrame, uint32, uint32, error) {
	if err := wsConn.SetReadDeadline(time.Now().Add(terminalLoginWaitTimeout)); err != nil {
		return nil, 0, 0, err
	}
	defer func() { _ = wsConn.SetReadDeadline(time.Time{}) }()

	for {
		_, rawMsg, err := wsConn.ReadMessage()
		if err != nil {
			return nil, 0, 0, err
		}
		var env wsClientEnvelope
		if err := json.Unmarshal(rawMsg, &env); err != nil {
			continue
		}
		if env.Action == "terminal:close" {
			return nil, 0, 0, errors.New("terminal closed before login")
		}
		if env.Action != "terminal:login" {
			continue
		}

		frame, cols, rows, rejectReason := buildTerminalCreateFrame(env.Data, ticket)
		if rejectReason != "" {
			_ = writeWSFrame(wsConn, "terminal:login_failed", map[string]any{"reason": rejectReason})
			return nil, 0, 0, errors.New(rejectReason)
		}
		return frame, cols, rows, nil
	}
}

// buildTerminalCreateFrame 将浏览器 terminal:login 载荷构造为节点建会话帧：
// 拒绝遗留 SSH 字段，票据预设优先于浏览器载荷，返回初始行列与拒绝原因。
func buildTerminalCreateFrame(rawData json.RawMessage, ticket *WSTicket) (*nodev1.TerminalClientFrame, uint32, uint32, string) {
	// 纯本地 PTY 终端：拒绝任何遗留 SSH / 跳板字段（host/port/password/allow_pivot）。
	if len(rawData) > 0 {
		var rawFields map[string]json.RawMessage
		if err := json.Unmarshal(rawData, &rawFields); err == nil {
			for _, forbidden := range []string{"host", "port", "password", "password_encrypted", "encrypted_password", "allow_pivot"} {
				if val, exists := rawFields[forbidden]; exists {
					trimmed := strings.TrimSpace(string(val))
					if trimmed != "" && trimmed != "null" && trimmed != `""` && trimmed != "0" && trimmed != "false" {
						return nil, 0, 0, "legacy SSH terminal fields are disabled (local PTY only)"
					}
				}
			}
		}
	}

	var p struct {
		Index    string `json:"index"`
		Username string `json:"username"`
		OsUser   string `json:"os_user"`
		Shell    string `json:"shell"`
		Cols     uint32 `json:"cols"`
		Rows     uint32 `json:"rows"`
	}
	if len(rawData) > 0 {
		_ = json.Unmarshal(rawData, &p)
	}

	username := strings.TrimSpace(p.Username)
	if username == "" && ticket != nil && ticket.Terminal != nil {
		username = strings.TrimSpace(ticket.Terminal.Username)
	}

	// Ticket 中的 os_user 与 shell 具有权威性；仅在票据未指定时采纳浏览器载荷。
	osUser := ""
	if ticket != nil && ticket.Terminal != nil {
		osUser = strings.TrimSpace(ticket.Terminal.OsUser)
	}
	if osUser == "" {
		osUser = strings.TrimSpace(p.OsUser)
	}

	shell := ""
	if ticket != nil && ticket.Terminal != nil {
		shell = strings.TrimSpace(ticket.Terminal.Shell)
	}
	if shell == "" {
		shell = strings.TrimSpace(p.Shell)
	}

	cols := p.Cols
	if cols == 0 && ticket != nil && ticket.Terminal != nil && ticket.Terminal.Cols > 0 {
		cols = ticket.Terminal.Cols
	}
	if cols == 0 {
		cols = 80
	}

	rows := p.Rows
	if rows == 0 && ticket != nil && ticket.Terminal != nil && ticket.Terminal.Rows > 0 {
		rows = ticket.Terminal.Rows
	}
	if rows == 0 {
		rows = 24
	}

	idx := p.Index
	if idx == "" {
		idx = fmt.Sprintf("idx-%d", time.Now().UnixNano())
	}

	frame := &nodev1.TerminalClientFrame{
		Frame: &nodev1.TerminalClientFrame_CreateSession{
			CreateSession: &nodev1.TerminalCreateSession{
				Index:    idx,
				Username: username,
				Cols:     cols,
				Rows:     rows,
				OsUser:   osUser,
				Shell:    shell,
			},
		},
	}
	return frame, cols, rows, ""
}

// signTerminalOpenSessionFrame 对 OpenSession 方法名、时间戳、nonce 与载荷
// SHA-512 摘要做 HMAC-SHA512 签名；生成的元数据头供节点侧验签。
func signTerminalOpenSessionFrame(nodeSignKey string, wireBytes []byte) (tsHeader, nonceHeader, hmacHeader string, err error) {
	var nonceBuf [16]byte
	if _, err := rand.Read(nonceBuf[:]); err != nil {
		return "", "", "", err
	}
	tsHeader = strconv.FormatFloat(float64(time.Now().UnixNano())/1e9, 'f', 6, 64)
	nonceHeader = hex.EncodeToString(nonceBuf[:])

	payloadSum := sha512.Sum512(wireBytes)
	payloadHash := hex.EncodeToString(payloadSum[:])
	msg := fmt.Sprintf("%s:%s:%s:%s", terminalOpenSessionMethod, tsHeader, nonceHeader, payloadHash)

	mac := hmac.New(sha512.New, []byte(nodeSignKey))
	_, _ = mac.Write([]byte(msg))
	hmacHeader = hex.EncodeToString(mac.Sum(nil))
	return tsHeader, nonceHeader, hmacHeader, nil
}

// terminalSession 是单个浏览器终端会话：WS 连接、节点 gRPC 流、命令守卫与
// 录制状态；wsWriteMu 保证并发帧写不交错，closeOnce 保证收尾幂等。
type terminalSession struct {
	server     *Server
	ws         *websocket.Conn
	grpcStream nodev1.TerminalService_OpenSessionClient
	nodeUUID   string
	ticket     *WSTicket
	guard      *commandGuard

	wsWriteMu sync.Mutex

	stateMu   sync.Mutex
	sessionID string
	cols      uint32
	rows      uint32
	castFile  *os.File
	castPath  string
	startedAt time.Time

	closeOnce sync.Once
}

// sendWS 在写锁保护下向浏览器发送一帧（双向泵送并发安全）。
func (ts *terminalSession) sendWS(action string, data any) error {
	ts.wsWriteMu.Lock()
	defer ts.wsWriteMu.Unlock()
	return writeWSFrame(ts.ws, action, data)
}

// writeWSFrame 发送 {"action", "data"} JSON 帧，写截止 5s。
func writeWSFrame(conn *websocket.Conn, action string, data any) error {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return conn.WriteJSON(map[string]any{
		"action": action,
		"data":   data,
	})
}

// pumpNodeToBrowser 节点→浏览器方向：SessionCreated 触发录制与审计事件，
// 输出 / 登录失败 / 未启用 / 会话关闭逐一映射为终端帧。
func (ts *terminalSession) pumpNodeToBrowser(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		frame, err := ts.grpcStream.Recv()
		if err == io.EOF {
			return io.EOF
		}
		if err != nil {
			return err
		}
		switch f := frame.Frame.(type) {
		case *nodev1.TerminalServerFrame_SessionCreated:
			sid := strings.TrimSpace(f.SessionCreated.Uuid)
			if err := ts.startRecording(sid); err != nil {
				_ = ts.sendWS("terminal:login_failed", map[string]any{"reason": err.Error()})
				return err
			}
			ts.publishSessionCreated(ctx, sid)
			_ = ts.sendWS("terminal:ready", map[string]any{
				"index":      f.SessionCreated.Index,
				"session_id": sid,
			})
		case *nodev1.TerminalServerFrame_Output:
			text := string(f.Output.Data)
			if text == "" {
				text = f.Output.Output
			}
			ts.recordEvent("o", text)
			if err := ts.sendWS("terminal:output", text); err != nil {
				return err
			}
		case *nodev1.TerminalServerFrame_LoginFailed:
			_ = ts.sendWS("terminal:login_failed", map[string]any{
				"index":  f.LoginFailed.Index,
				"reason": f.LoginFailed.Reason,
			})
		case *nodev1.TerminalServerFrame_NotEnabled:
			_ = ts.sendWS("terminal:login_failed", map[string]any{
				"index":       f.NotEnabled.Index,
				"reason":      f.NotEnabled.Msg,
				"not_enabled": true,
			})
		case *nodev1.TerminalServerFrame_SessionClosed:
			_ = ts.sendWS("terminal:close", map[string]any{
				"session_id": f.SessionClosed.Uuid,
				"reason":     f.SessionClosed.Reason,
			})
			ts.finalize(f.SessionClosed.Reason)
			return io.EOF
		}
	}
}

// pumpBrowserToNode 浏览器→节点方向：输入经命令守卫检查（命中即阻断并审计），
// resize 同步会话行列，close 通知节点并收尾。
func (ts *terminalSession) pumpBrowserToNode(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, rawMsg, err := ts.ws.ReadMessage()
		if err != nil {
			return err
		}
		var env wsClientEnvelope
		if err := json.Unmarshal(rawMsg, &env); err != nil {
			continue
		}

		switch env.Action {
		case "terminal:login":
			_ = ts.sendWS("terminal:login_failed", map[string]any{"reason": "terminal session already initialized"})

		case "terminal:input":
			inputStr := parseTerminalInput(env.Data)
			if inputStr == "" {
				continue
			}
			if blocked, pattern := ts.guard.Check(inputStr); blocked {
				_ = ts.sendWS("terminal:output", "\r\n\x1b[31m[Tenon Security] Dangerous command blocked by policy\x1b[0m\r\n")
				if ts.server.opts.Events != nil {
					_, _ = ts.server.opts.Events.PublishEvent(ctx, "terminal.command_blocked", ts.nodeUUID, map[string]any{
						"node_uuid":  ts.nodeUUID,
						"session_id": ts.currentSessionID(),
						"user_id":    ts.ticket.UserID,
						"username":   ts.ticket.Username,
						"pattern":    pattern,
					})
				}
				continue
			}
			ts.recordEvent("i", inputStr)
			if err := ts.grpcStream.Send(&nodev1.TerminalClientFrame{
				Frame: &nodev1.TerminalClientFrame_Input{
					Input: &nodev1.TerminalInput{
						Uuid:    ts.currentSessionID(),
						Data:    []byte(inputStr),
						Command: inputStr,
					},
				},
			}); err != nil {
				return err
			}

		case "terminal:resize":
			var p struct {
				Cols uint32 `json:"cols"`
				Rows uint32 `json:"rows"`
			}
			if err := json.Unmarshal(env.Data, &p); err != nil || p.Cols == 0 || p.Rows == 0 {
				continue
			}
			ts.stateMu.Lock()
			ts.cols = p.Cols
			ts.rows = p.Rows
			sid := ts.sessionID
			ts.stateMu.Unlock()
			if err := ts.grpcStream.Send(&nodev1.TerminalClientFrame{
				Frame: &nodev1.TerminalClientFrame_Resize{
					Resize: &nodev1.TerminalResize{
						Uuid: sid,
						Cols: p.Cols,
						Rows: p.Rows,
					},
				},
			}); err != nil {
				return err
			}

		case "terminal:close":
			sid := ts.currentSessionID()
			_ = ts.grpcStream.Send(&nodev1.TerminalClientFrame{
				Frame: &nodev1.TerminalClientFrame_CloseSession{
					CloseSession: &nodev1.TerminalCloseSession{Uuid: sid},
				},
			})
			_ = ts.grpcStream.CloseSend()
			ts.finalize("closed by user")
			return nil
		}
	}
}

// parseTerminalInput 兼容两种输入载荷：裸字符串与 {command|data} 对象。
func parseTerminalInput(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		return direct
	}
	var obj struct {
		Command string `json:"command"`
		Data    string `json:"data"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if obj.Command != "" {
			return obj.Command
		}
		return obj.Data
	}
	return ""
}

func (ts *terminalSession) currentSessionID() string {
	ts.stateMu.Lock()
	sid := ts.sessionID
	ts.stateMu.Unlock()
	return sid
}

// startRecording 打开 asciicast v2 录制文件（O_EXCL 防覆盖）：session_id 须
// 为 UUID，落盘路径经相对性校验防目录逃逸；写入含初始行列的头部帧。
func (ts *terminalSession) startRecording(sessionID string) error {
	if !uuidRegex.MatchString(sessionID) {
		return errors.New("invalid session_id returned by node")
	}
	baseDir := filepath.Clean(ts.server.opts.TerminalRecordDir)
	nodeDir := filepath.Join(baseDir, ts.nodeUUID)
	if err := os.MkdirAll(nodeDir, 0o750); err != nil {
		return fmt.Errorf("create terminal record dir: %w", err)
	}
	target := filepath.Join(nodeDir, sessionID+".cast")
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || strings.HasPrefix(rel, "..") {
		return errors.New("terminal record path escape rejected")
	}

	f, err := os.OpenFile(absTarget, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o640)
	if err != nil {
		return fmt.Errorf("open cast file: %w", err)
	}

	now := time.Now()
	ts.stateMu.Lock()
	ts.sessionID = sessionID
	ts.castFile = f
	ts.castPath = absTarget
	ts.startedAt = now
	cols := ts.cols
	rows := ts.rows
	ts.stateMu.Unlock()

	header, _ := json.Marshal(map[string]any{
		"version":   2,
		"width":     cols,
		"height":    rows,
		"timestamp": now.Unix(),
		"env":       map[string]string{"TERM": "xterm-256color"},
	})
	ts.stateMu.Lock()
	defer ts.stateMu.Unlock()
	if ts.castFile == nil {
		return errors.New("terminal recording closed before header")
	}
	if _, err := ts.castFile.Write(append(header, '\n')); err != nil {
		_ = ts.castFile.Close()
		ts.castFile = nil
		return fmt.Errorf("write terminal recording header: %w", err)
	}
	return nil
}

// publishSessionCreated 在就绪前记录已认证身份。事件存储的临时故障不阻止
// 已开始录制的 PTY 继续运行；有界的独立重试可能在关闭后到达，由宿主处理。
func (ts *terminalSession) publishSessionCreated(ctx context.Context, sid string) {
	publisher := ts.server.opts.Events
	if publisher == nil {
		log.Print("[terminal-audit] session creation publisher unavailable")
		return
	}
	node := ts.nodeUUID
	payload := map[string]any{"node_uuid": node, "session_id": sid,
		"user_id": ts.ticket.UserID, "client_ip": ts.ws.RemoteAddr().String()}
	first, cancel := context.WithTimeout(ctx, time.Second)
	_, err := publisher.PublishEvent(first, "terminal.session_created", node, payload)
	cancel()
	if err == nil {
		return
	}
	go func() {
		for _, delay := range []time.Duration{250 * time.Millisecond, time.Second, 3 * time.Second} {
			time.Sleep(delay)
			attempt, stop := context.WithTimeout(context.Background(), time.Second)
			_, retryErr := publisher.PublishEvent(attempt, "terminal.session_created", node, payload)
			stop()
			if retryErr == nil {
				return
			}
		}
		log.Print("[terminal-audit] session creation event retry exhausted")
	}()
}

// recordEvent 以 [elapsed, type, text] 行追加录制；录制未开启时静默跳过。
func (ts *terminalSession) recordEvent(streamType, text string) {
	ts.stateMu.Lock()
	f := ts.castFile
	started := ts.startedAt
	if f == nil {
		ts.stateMu.Unlock()
		return
	}
	elapsed := time.Since(started).Seconds()
	line, err := json.Marshal([]any{elapsed, streamType, text})
	if err == nil {
		_, _ = f.Write(append(line, '\n'))
	}
	ts.stateMu.Unlock()
}

// finalize 幂等收尾：关闭录制文件并发布 terminal.session_closed 审计事件
// （含时长、原因与录制路径）。
func (ts *terminalSession) finalize(reason string) {
	ts.closeOnce.Do(func() {
		ts.stateMu.Lock()
		f := ts.castFile
		ts.castFile = nil
		sid := ts.sessionID
		castPath := ts.castPath
		started := ts.startedAt
		ts.stateMu.Unlock()

		if f != nil {
			_ = f.Close()
		}
		if sid != "" && ts.server.opts.Events != nil {
			var dur float64
			if !started.IsZero() {
				dur = time.Since(started).Seconds()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, _ = ts.server.opts.Events.PublishEvent(ctx, "terminal.session_closed", ts.nodeUUID, map[string]any{
				"node_uuid":        ts.nodeUUID,
				"session_id":       sid,
				"user_id":          ts.ticket.UserID,
				"username":         ts.ticket.Username,
				"cast_path":        castPath,
				"duration_seconds": dur,
				"reason":           reason,
			})
		}
	})
}

// commandGuard 是终端命令守卫：禁用命令编译为正则集合，同时匹配原始输入、
// 去粘贴视图与行缓冲（模拟终端行编辑语义）。
type commandGuard struct {
	mu          sync.Mutex
	patterns    []*regexp.Regexp
	lineBuf     string
	bracketTail string
}

// compileCommandGuard 从票据 ForbiddenCommands、DisableCommandList 与
// Terminal.CommandPolicy 汇总禁用模式；DangerCommandMode 为 block 时额外
// 并入 DangerCommandList；非法正则按字面量匹配。
func compileCommandGuard(ticket *WSTicket) *commandGuard {
	g := &commandGuard{}
	if ticket == nil {
		return g
	}
	addPattern := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		re, err := regexp.Compile(trimmed)
		if err != nil {
			re = regexp.MustCompile(regexp.QuoteMeta(trimmed))
		}
		g.patterns = append(g.patterns, re)
	}
	for _, p := range ticket.ForbiddenCommands {
		addPattern(p)
	}
	for _, line := range strings.Split(ticket.DisableCommandList, "\n") {
		addPattern(line)
	}
	if ticket.Terminal != nil {
		for _, line := range strings.Split(ticket.Terminal.CommandPolicy.DisableCommandList, "\n") {
			addPattern(line)
		}
		if strings.EqualFold(ticket.Terminal.CommandPolicy.DangerCommandMode, "block") {
			for _, line := range strings.Split(ticket.Terminal.CommandPolicy.DangerCommandList, "\n") {
				addPattern(line)
			}
		}
	}
	return g
}

// stripBracketedPaste 仅从策略视图移除 xterm 的两个标准粘贴定界符；传给
// 节点与审计的输入保持原样。不完整的定界符跨 WebSocket 帧保留，最多五字节。
func (g *commandGuard) stripBracketedPaste(input string) string {
	const begin, end = "\x1b[200~", "\x1b[201~"
	if g.bracketTail == "" && !strings.ContainsRune(input, '\x1b') {
		return input
	}
	text := g.bracketTail + input
	g.bracketTail = ""
	var result strings.Builder
	for len(text) > 0 {
		switch {
		case strings.HasPrefix(text, begin):
			text = text[len(begin):]
		case strings.HasPrefix(text, end):
			text = text[len(end):]
		case strings.HasPrefix(begin, text) || strings.HasPrefix(end, text):
			g.bracketTail = text
			return result.String()
		default:
			result.WriteByte(text[0])
			text = text[1:]
		}
	}
	return result.String()
}

// Check 判定输入是否命中禁用模式，返回 (是否阻断, 命中模式)。逐字符维护
// 行缓冲（退格 / 回车语义），命中即清空缓冲与粘贴尾巴防连续误报。
func (g *commandGuard) Check(input string) (bool, string) {
	if g == nil || len(g.patterns) == 0 {
		return false, ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	semantic := g.stripBracketedPaste(input)
	for _, re := range g.patterns {
		if re.MatchString(input) || (semantic != "" && semantic != input && re.MatchString(semantic)) {
			g.lineBuf = ""
			g.bracketTail = ""
			return true, re.String()
		}
	}

	for _, r := range semantic {
		switch r {
		case '\r', '\n':
			for _, re := range g.patterns {
				if re.MatchString(g.lineBuf) {
					g.lineBuf = ""
					g.bracketTail = ""
					return true, re.String()
				}
			}
			g.lineBuf = ""
		case '\x7f', '\b':
			if len(g.lineBuf) > 0 {
				runes := []rune(g.lineBuf)
				g.lineBuf = string(runes[:len(runes)-1])
			}
		default:
			g.lineBuf += string(r)
			if len(g.lineBuf) > 4096 {
				g.lineBuf = g.lineBuf[len(g.lineBuf)-2048:]
			}
			for _, re := range g.patterns {
				if re.MatchString(g.lineBuf) {
					g.lineBuf = ""
					g.bracketTail = ""
					return true, re.String()
				}
			}
		}
	}
	return false, ""
}

// ListenAndServe 在 ln 上启动 HTTP 服务；ctx 取消时 5s 优雅关闭，
// ErrServerClosed 归一为 nil。
func (s *Server) ListenAndServe(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
