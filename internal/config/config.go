package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime settings for tenon-gateway.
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
	PipObjectBaseURL  string
	PipConcurrency    int
	PipRequestTimeout time.Duration
}

// LoadFromEnv constructs Config from environment variables with safe defaults.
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

	return Config{
		GatewayID:              envOrDefault("GATEWAY_ID", hostname),
		MTLSAddr:               envOrDefault("GATEWAY_MTLS_ADDR", ":8443"),
		InternalGRPCAddr:       internalGRPCAddr,
		InternalAdvertiseAddr:  advertiseAddr,
		WSAddr:                 envOrDefault("GATEWAY_WS_ADDR", ":8090"),
		InternalSecret:         internalSecret,
		PanelInternalURL:       strings.TrimRight(envOrDefault("TENON_PANEL_INTERNAL_URL", "http://127.0.0.1:8000"), "/"),
		TLSCertPath:            strings.TrimSpace(os.Getenv("GATEWAY_TLS_CERT_PATH")),
		TLSKeyPath:             strings.TrimSpace(os.Getenv("GATEWAY_TLS_KEY_PATH")),
		CACertPath:             strings.TrimSpace(os.Getenv("GATEWAY_CA_CERT_PATH")),
		RedisURL:               envOrDefault("REDIS_URL", "redis://localhost:6379"),
		TDengineURL:            strings.TrimRight(strings.TrimSpace(os.Getenv("TDENGINE_URL")), "/"),
		TDengineUser:           envOrDefault("TDENGINE_USER", "root"),
		TDenginePassword:       envOrDefault("TDENGINE_PASSWORD", "taosdata"),
		TDengineDB:             envOrDefault("TDENGINE_DB", "tenon"),
		TDengineKeepDays:       envIntOrDefault("TDENGINE_KEEP_DAYS", 180),
		TelemetryBatchSize:     envIntOrDefault("GATEWAY_TELEMETRY_BATCH_SIZE", 500),
		TelemetryFlushInterval: envDurationOrDefault("GATEWAY_TELEMETRY_FLUSH_INTERVAL", time.Second),
		TelemetryDegradedTTL:   envDurationOrDefault("GATEWAY_TELEMETRY_DEGRADED_TTL", 300*time.Second),
		NodeMaxInflight:        envIntOrDefault("GATEWAY_NODE_MAX_INFLIGHT", 64),
		RouteTTL:               envDurationOrDefault("GATEWAY_ROUTE_TTL", 90*time.Second),
		CRLSyncInterval:        envDurationOrDefault("GATEWAY_CRL_SYNC_INTERVAL", 60*time.Second),
		CAReloadInterval:       envDurationOrDefault("GATEWAY_CA_RELOAD_INTERVAL", 60*time.Second),
		TerminalRecordDir:      envOrDefault("GATEWAY_TERMINAL_RECORD_DIR", "data/terminal_records"),
		MaxRecvMsgSize:         envIntOrDefault("GATEWAY_MAX_RECV_MSG_SIZE", 32*1024*1024),
		WSAllowedOrigins:       wsOrigins,
		ShutdownTimeout:        envDurationOrDefault("GATEWAY_SHUTDOWN_TIMEOUT", 10*time.Second),
		PipAddr:                envOrDefault("GATEWAY_PIP_ADDR", ""),
		PipBasePath:            envOrDefault("GATEWAY_PIP_BASE_PATH", "/pip"),
		PipObjectBaseURL:       strings.TrimSpace(os.Getenv("GATEWAY_PIP_OBJECT_BASE_URL")),
		PipConcurrency:         envIntOrDefault("GATEWAY_PIP_CONCURRENCY", 32),
		PipRequestTimeout:      envDurationOrDefault("GATEWAY_PIP_REQUEST_TIMEOUT", 15*time.Second),
	}
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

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
