// Package config 从环境变量装配 tenon-gateway 的全部运行时配置。
//
// 所有配置项都带安全默认值：缺失或非法的环境变量回落默认值，
// 不会因单个配置错误导致进程启动失败（除必需项外）。
package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config 持有 tenon-gateway 的全部运行时配置，由 LoadFromEnv 从环境变量装配。
type Config struct {
	GatewayID             string
	MTLSAddr              string
	InternalGRPCAddr      string
	InternalAdvertiseAddr string
	WSAddr                string
	InternalSecret        string
	PanelInternalURL      string

	TLSCertPath string
	TLSKeyPath  string
	CACertPath  string

	RedisURL string

	TDengineURL      string
	TDengineUser     string
	TDenginePassword string
	TDengineDB       string
	TDengineKeepDays int

	TelemetryBatchSize     int
	TelemetryFlushInterval time.Duration
	TelemetryDegradedTTL   time.Duration

	NodeMaxInflight  int
	RouteTTL         time.Duration
	CRLSyncInterval  time.Duration
	CAReloadInterval time.Duration

	TerminalRecordDir string
	MaxRecvMsgSize    int
	WSAllowedOrigins  []string
	ShutdownTimeout   time.Duration

	PipAddr           string
	PipBasePath       string
	PipConcurrency    int
	PipRequestTimeout time.Duration

	RelayAddr                    string
	RelayAdvertiseAddr           string
	RelayCACertPath              string
	RelayTLSCertPath             string
	RelayTLSKeyPath              string
	ServiceProxyAddr             string
	PanelPublicURL               string
	ServiceProxySyncInterval     time.Duration
	ServiceProxyDialTimeout      time.Duration
	ServiceProxyMaxGlobalStreams int
	ServiceProxyMaxPluginStreams int
	ServiceProxyMaxNodeStreams   int
}

// LoadFromEnv 从环境变量构造 Config，缺省项回落安全默认值。
//
// 关键回落逻辑：
//   - GATEWAY_ID 缺省取主机名；
//   - 内部 gRPC 通告地址缺省由监听地址推导（:port 形式补 127.0.0.1 前缀）；
//   - 内部密钥兼容 TENON_GATEWAY_INTERNAL_SECRET 与 GATEWAY_INTERNAL_SECRET 两个变量名；
//   - Panel 公开地址缺省回落内部地址（本地直连场景）。
func LoadFromEnv() Config {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "tenon-gateway"
	}

	internalGRPCAddr := envOrDefault("GATEWAY_INTERNAL_GRPC_ADDR", ":9443")
	advertiseAddr := strings.TrimSpace(os.Getenv("GATEWAY_INTERNAL_ADVERTISE_ADDR"))
	if advertiseAddr == "" {
		if strings.HasPrefix(internalGRPCAddr, ":") {
			advertiseAddr = "127.0.0.1" + internalGRPCAddr
		} else {
			advertiseAddr = internalGRPCAddr
		}
	}

	internalSecret := strings.TrimSpace(os.Getenv("TENON_GATEWAY_INTERNAL_SECRET"))
	if internalSecret == "" {
		internalSecret = strings.TrimSpace(os.Getenv("GATEWAY_INTERNAL_SECRET"))
	}

	var wsOrigins []string
	if rawOrigins := strings.TrimSpace(os.Getenv("GATEWAY_WS_ALLOWED_ORIGINS")); rawOrigins != "" {
		for _, item := range strings.Split(rawOrigins, ",") {
			trimmed := strings.TrimSpace(item)
			if trimmed != "" {
				wsOrigins = append(wsOrigins, trimmed)
			}
		}
	}

	panelInternalURL := strings.TrimRight(envOrDefault("TENON_PANEL_INTERNAL_URL", "http://127.0.0.1:8000"), "/")
	panelPublicURL := strings.TrimRight(strings.TrimSpace(os.Getenv("GATEWAY_PANEL_PUBLIC_URL")), "/")
	if panelPublicURL == "" {
		panelPublicURL = strings.TrimRight(strings.TrimSpace(os.Getenv("TENON_PANEL_PUBLIC_URL")), "/")
	}
	if panelPublicURL == "" {
		panelPublicURL = panelInternalURL
	}

	return Config{
		GatewayID:                    envOrDefault("GATEWAY_ID", hostname),
		MTLSAddr:                     envOrDefault("GATEWAY_MTLS_ADDR", ":8443"),
		InternalGRPCAddr:             internalGRPCAddr,
		InternalAdvertiseAddr:        advertiseAddr,
		WSAddr:                       envOrDefault("GATEWAY_WS_ADDR", ":8090"),
		InternalSecret:               internalSecret,
		PanelInternalURL:             panelInternalURL,
		TLSCertPath:                  strings.TrimSpace(os.Getenv("GATEWAY_TLS_CERT_PATH")),
		TLSKeyPath:                   strings.TrimSpace(os.Getenv("GATEWAY_TLS_KEY_PATH")),
		CACertPath:                   strings.TrimSpace(os.Getenv("GATEWAY_CA_CERT_PATH")),
		RedisURL:                     envOrDefault("REDIS_URL", "redis://localhost:6379"),
		TDengineURL:                  strings.TrimRight(strings.TrimSpace(os.Getenv("TDENGINE_URL")), "/"),
		TDengineUser:                 envOrDefault("TDENGINE_USER", "root"),
		TDenginePassword:             envOrDefault("TDENGINE_PASSWORD", "taosdata"),
		TDengineDB:                   envOrDefault("TDENGINE_DB", "tenon"),
		TDengineKeepDays:             envIntOrDefault("TDENGINE_KEEP_DAYS", 180),
		TelemetryBatchSize:           envIntOrDefault("GATEWAY_TELEMETRY_BATCH_SIZE", 500),
		TelemetryFlushInterval:       envDurationOrDefault("GATEWAY_TELEMETRY_FLUSH_INTERVAL", time.Second),
		TelemetryDegradedTTL:         envDurationOrDefault("GATEWAY_TELEMETRY_DEGRADED_TTL", 300*time.Second),
		NodeMaxInflight:              envIntOrDefault("GATEWAY_NODE_MAX_INFLIGHT", 64),
		RouteTTL:                     envDurationOrDefault("GATEWAY_ROUTE_TTL", 90*time.Second),
		CRLSyncInterval:              envDurationOrDefault("GATEWAY_CRL_SYNC_INTERVAL", 60*time.Second),
		CAReloadInterval:             envDurationOrDefault("GATEWAY_CA_RELOAD_INTERVAL", 60*time.Second),
		TerminalRecordDir:            envOrDefault("GATEWAY_TERMINAL_RECORD_DIR", "data/terminal_records"),
		MaxRecvMsgSize:               envIntOrDefault("GATEWAY_MAX_RECV_MSG_SIZE", 32*1024*1024),
		WSAllowedOrigins:             wsOrigins,
		ShutdownTimeout:              envDurationOrDefault("GATEWAY_SHUTDOWN_TIMEOUT", 10*time.Second),
		PipAddr:                      envOrDefault("GATEWAY_PIP_ADDR", ""),
		PipBasePath:                  envOrDefault("GATEWAY_PIP_BASE_PATH", "/pip"),
		PipConcurrency:               envIntOrDefault("GATEWAY_PIP_CONCURRENCY", 32),
		PipRequestTimeout:            envDurationOrDefault("GATEWAY_PIP_REQUEST_TIMEOUT", 75*time.Second),
		RelayAddr:                    strings.TrimSpace(os.Getenv("GATEWAY_RELAY_ADDR")),
		RelayAdvertiseAddr:           strings.TrimSpace(os.Getenv("GATEWAY_RELAY_ADVERTISE_ADDR")),
		RelayCACertPath:              strings.TrimSpace(os.Getenv("GATEWAY_RELAY_CA_CERT_PATH")),
		RelayTLSCertPath:             strings.TrimSpace(os.Getenv("GATEWAY_RELAY_TLS_CERT_PATH")),
		RelayTLSKeyPath:              strings.TrimSpace(os.Getenv("GATEWAY_RELAY_TLS_KEY_PATH")),
		ServiceProxyAddr:             strings.TrimSpace(os.Getenv("GATEWAY_SERVICE_PROXY_ADDR")),
		PanelPublicURL:               panelPublicURL,
		ServiceProxySyncInterval:     envDurationOrDefault("GATEWAY_SERVICE_PROXY_SYNC_INTERVAL", 5*time.Second),
		ServiceProxyDialTimeout:      envDurationOrDefault("GATEWAY_SERVICE_PROXY_DIAL_TIMEOUT", 5*time.Second),
		ServiceProxyMaxGlobalStreams: envIntOrDefault("GATEWAY_SERVICE_PROXY_MAX_STREAMS", 1024),
		ServiceProxyMaxPluginStreams: envIntOrDefault("GATEWAY_SERVICE_PROXY_MAX_PLUGIN_STREAMS", 128),
		ServiceProxyMaxNodeStreams:   envIntOrDefault("GATEWAY_SERVICE_PROXY_MAX_NODE_STREAMS", 64),
	}
}

// envOrDefault 读取字符串环境变量，空白或缺失时返回默认值。
func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// envIntOrDefault 读取正整数环境变量；缺失、非法或非正值时返回默认值。
func envIntOrDefault(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	parsed, err := strconv.Atoi(v)
	if err != nil || parsed <= 0 {
		return def
	}
	return parsed
}

// envDurationOrDefault 读取时长环境变量：优先 Go duration 字符串（如 "90s"），
// 其次兼容纯秒数（如 "90"）；均非法时返回默认值。
func envDurationOrDefault(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return def
}
