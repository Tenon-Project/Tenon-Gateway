// Package pipproxy 网关只读索引入口（T06）。
//
// 按附录协议实现 Simple Repository API 的只读对外契约：根页列出授权
// 项目、项目页列出候选文件、HTML/JSON 按 Accept 协商、下载地址改写为
// /pip/files/{opaque_id}/{filename} 受控引用。策略（会话鉴权、授权项目
// 集与文件引用表）由依赖注入的 PolicyProvider 提供——网关不直连业务
// 数据库，客户端传上游 URL 一律拒绝。
package pipproxy

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// PolicyProvider 是 Panel 注入的会话校验与授权策略视图。
//
// T06 阶段以接口隔离：Panel 内部接口实现（Django 侧在后续任务接线），
// 网关单测使用内存实现。实现方必须逐请求校验短时授权与撤销状态。
type PolicyProvider interface {
	// AuthorizeSession 校验 Authorization 头，返回会话可见的项目集合；
	// 未授权返回错误（401/403 由服务层映射）。
	AuthorizeSession(ctx context.Context, authorization string) (*SessionPolicy, error)
	// ResolveFile 按 opaque_id 校验会话对该文件的授权，返回对外可下
	// 载的真实地址（短期 S3 跳转或网关转发由 T08 接入；本任务只回地址）。
	ResolveFile(ctx context.Context, authorization string, opaqueID string) (*FileTarget, error)
}

// SessionPolicy 是一次授权会话的项目视图。
type SessionPolicy struct {
	SessionID   string
	ProjectList []string // 授权项目规范名（已按组过滤、排序由提供方保证）
	GroupID     string
	// GroupScoped 表示会话按源组全可见（未限定单项目）：项目页对组内
	// 任意规范名放行（冷缓存首访新项目不因快照未产生被拒）。
	GroupScoped bool
}

// FileTarget 是受控文件引用的解析结果。
type FileTarget struct {
	Filename string
	Target   *url.URL // 鉴权后生成的短期只读地址
	// Header 为跳转响应需要附加的头（如签名相关），不含凭证本体。
	Header http.Header
}

// ServerConfig 是 pip 入口服务配置（独立并发预算与超时）。
type ServerConfig struct {
	// WaitPart 等待分片就绪信号（订阅 Redis 频道）；nil 时流式取件每次
	// 最多等 1s 后重查状态。
	WaitPart func(context.Context, string)
	BasePath string // 对外基址，如 /pip
	Provider PolicyProvider
	// Resolver 是文件取件决策提供方（T08；未接线时 /files/ 返回 404）。
	Resolver Resolver
	// ConcurrencyLimit 是索引/文件鉴权的并发预算（0 = 不限制，仅测试用）。
	ConcurrencyLimit int
	// RequestTimeout 是单请求完成策略校验与响应构造的上限。
	RequestTimeout time.Duration
	// Transfer 是流式转发参数（零值用 DefaultTransferConfig）。
	Transfer TransferConfig
}

// Server 是 pip 只读索引入口。
type Server struct {
	cfg      ServerConfig
	sem      chan struct{}
	transfer TransferConfig
	mu       sync.Mutex
	closed   bool
}

// NewServer 构造 pip 入口服务。
func NewServer(cfg ServerConfig) *Server {
	if cfg.BasePath == "" {
		cfg.BasePath = "/pip"
	}
	cfg.BasePath = strings.TrimSuffix(cfg.BasePath, "/")
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 15 * time.Second
	}
	if cfg.Transfer.MaxCopyBuffer <= 0 {
		cfg.Transfer = DefaultTransferConfig()
	}
	s := &Server{cfg: cfg, transfer: cfg.Transfer}
	if cfg.ConcurrencyLimit > 0 {
		s.sem = make(chan struct{}, cfg.ConcurrencyLimit)
	}
	return s
}

// Register 把入口路由挂载到 mux（路径前缀 BasePath）。
//
// 路由形态：
//   - GET  {BasePath}/simple/            根页与项目页（前缀分发）
//   - GET  {BasePath}/files/{id}/{name}  受控文件引用（逐次鉴权）
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc(s.cfg.BasePath+"/simple/", s.guard(s.handleSimpleRoot))
	mux.HandleFunc(s.cfg.BasePath+"/files/", s.guard(s.handleFileDownload))
}

// guard 施加并发预算、超时与方法约束（只接受 GET/HEAD）。
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if s.sem != nil {
			select {
			case s.sem <- struct{}{}:
				defer func() { <-s.sem }()
			default:
				http.Error(w, "pip proxy busy", http.StatusServiceUnavailable)
				return
			}
		}
		timeout := s.cfg.RequestTimeout
		if strings.HasPrefix(r.URL.Path, s.cfg.BasePath+"/files/") {
			timeout = s.transfer.RequestTimeout
			if timeout <= 0 {
				timeout = 30 * time.Minute
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		next(w, r.WithContext(ctx))
	}
}

// Handler 返回可直接挂到 http.Server 的入口（测试与嵌入两用）。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.Register(mux)
	return mux
}
