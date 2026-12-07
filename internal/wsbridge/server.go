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

const (
	RedisKeyWSTicketPrefix    = "sm:gw:ws_ticket:"
	terminalOpenSessionMethod = "/tenon.node.v1.TerminalService/OpenSession"
	terminalLoginWaitTimeout  = 30 * time.Second
	maxWSMessageBytes         = 1 << 20
)

var (
	uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

	// Atomically read and delete a one-time WebSocket ticket.
	consumeTicketLua = redis.NewScript(`
local val = redis.call('GET', KEYS[1])
if val then
	redis.call('DEL', KEYS[1])
end
return val
`)
)

// TunnelResolver resolves active node sessions and reverse gRPC ClientConns.
type TunnelResolver interface {
	GetReverseClientConn(nodeUUID string) (*tunnel.NodeSession, *grpc.ClientConn, bool)
	ConnectedCount() uint32
}

// WSTicketCommandPolicy mirrors Django's terminal_audit policy embedded inside ws_ticket.
type WSTicketCommandPolicy struct {
	Enable             bool   `json:"enable"`
	DisableTabKey      bool   `json:"disable_tab_key"`
	WarnCommandList    string `json:"warn_command_list"`
	DangerCommandList  string `json:"danger_command_list"`
	DangerCommandMode  string `json:"danger_command_mode"`
	DisableCommandList string `json:"disable_command_list"`
}

// WSTerminalPreset mirrors Django's nested terminal config inside ws_ticket.
type WSTerminalPreset struct {
	Host              string                `json:"host"`
	Port              uint32                `json:"port"`
	Username          string                `json:"username"`
	PasswordEncrypted string                `json:"password_encrypted"`
	Cols              uint32                `json:"cols"`
	Rows              uint32                `json:"rows"`
	CommandPolicy     WSTicketCommandPolicy `json:"command_policy"`
	IsSuperuser       bool                  `json:"is_superuser"`
}

// WSTicket represents the JSON payload stored under sm:gw:ws_ticket:<ticket>.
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
	AllowPivot         bool              `json:"allow_pivot"`
	Terminal           *WSTerminalPreset `json:"terminal,omitempty"`
}

// Options configures the browser WebSocket bridge server.
type Options struct {
	GatewayID         string
	TerminalRecordDir string
	AllowedOrigins    []string
	Redis             redis.UniversalClient
	Tunnels           TunnelResolver
	LiveHub           *telemetry.LiveHub
	Events            *events.Publisher
}

// Server serves /healthz, /ws/node/terminal/<uuid>/, and /ws/node/live/<uuid>/.
type Server struct {
	opts     Options
	upgrader websocket.Upgrader
	mux      *http.ServeMux
}

// NewServer constructs a configured wsbridge HTTP/WebSocket server.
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

// Handler returns the HTTP handler for testing or embedding into http.Server.
func (s *Server) Handler() http.Handler {
	return s.mux
}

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

// --- Live Telemetry WS (/ws/node/live/<uuid>/) ---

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

	// Send initial snapshot from Redis if available.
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

	// Read loop detects client disconnect / pongs.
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
				Frame           json.RawMessage `json:"frame"`
			}
			if err := json.Unmarshal([]byte(msg.Payload), &env); err != nil {
				continue
			}
			// Skip messages originated on this gateway; already delivered in-memory via LiveHub.
			if env.OriginGatewayID != "" && env.OriginGatewayID == s.opts.GatewayID {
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

// --- Interactive Terminal WS (/ws/node/terminal/<uuid>/) ---

type wsClientEnvelope struct {
	Action string          `json:"action"`
	Data   json.RawMessage `json:"data"`
}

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

	// Wait for browser's first terminal:login frame before opening TerminalService.OpenSession
	// so the first TerminalClientFrame can be deterministically marshaled and HMAC-SHA512 signed.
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

func buildTerminalCreateFrame(rawData json.RawMessage, ticket *WSTicket) (*nodev1.TerminalClientFrame, uint32, uint32, string) {
	var p struct {
		Index             string `json:"index"`
		Host              string `json:"host"`
		Port              uint32 `json:"port"`
		Username          string `json:"username"`
		PasswordEncrypted string `json:"password_encrypted"`
		EncryptedPassword string `json:"encrypted_password"`
		Cols              uint32 `json:"cols"`
		Rows              uint32 `json:"rows"`
	}
	if len(rawData) > 0 {
		_ = json.Unmarshal(rawData, &p)
	}

	// 票据中的目标已在 Panel 完成 RBAC 与 SSRF 解析，浏览器不得覆盖。
	host := ""
	allowPivot := false
	if ticket != nil && ticket.Terminal != nil && strings.TrimSpace(ticket.Terminal.Host) != "" {
		host = strings.TrimSpace(ticket.Terminal.Host)
		allowPivot = ticket.AllowPivot
	} else {
		host = strings.TrimSpace(p.Host)
		if host == "" {
			host = "127.0.0.1"
		}
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" && !allowPivot {
		return nil, 0, 0, "terminal pivot not permitted by ticket"
	}

	port := p.Port
	if ticket != nil && ticket.Terminal != nil && ticket.Terminal.Port > 0 {
		port = ticket.Terminal.Port
	}
	if port == 0 {
		port = 22
	}

	username := p.Username
	if username == "" && ticket != nil && ticket.Terminal != nil {
		username = ticket.Terminal.Username
	}

	pwd := p.PasswordEncrypted
	if pwd == "" {
		pwd = p.EncryptedPassword
	}
	if pwd == "" && ticket != nil && ticket.Terminal != nil {
		pwd = ticket.Terminal.PasswordEncrypted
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
				Index:             idx,
				Host:              host,
				Port:              port,
				Username:          username,
				PasswordEncrypted: pwd,
				Cols:              cols,
				Rows:              rows,
				AllowPivot:        allowPivot,
			},
		},
	}
	return frame, cols, rows, ""
}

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

func (ts *terminalSession) sendWS(action string, data any) error {
	ts.wsWriteMu.Lock()
	defer ts.wsWriteMu.Unlock()
	return writeWSFrame(ts.ws, action, data)
}

func writeWSFrame(conn *websocket.Conn, action string, data any) error {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return conn.WriteJSON(map[string]any{
		"action": action,
		"data":   data,
	})
}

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

	f, err := os.OpenFile(absTarget, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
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
	if ts.castFile != nil {
		_, _ = ts.castFile.Write(append(header, '\n'))
	}
	ts.stateMu.Unlock()
	return nil
}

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

type commandGuard struct {
	mu       sync.Mutex
	patterns []*regexp.Regexp
	lineBuf  string
}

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

func (g *commandGuard) Check(input string) (bool, string) {
	if g == nil || len(g.patterns) == 0 {
		return false, ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	for _, re := range g.patterns {
		if re.MatchString(input) {
			g.lineBuf = ""
			return true, re.String()
		}
	}

	for _, r := range input {
		switch r {
		case '\r', '\n':
			for _, re := range g.patterns {
				if re.MatchString(g.lineBuf) {
					g.lineBuf = ""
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
					return true, re.String()
				}
			}
		}
	}
	return false, ""
}

// ListenAndServe starts an HTTP server on addr with graceful shutdown support.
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
