package config

import (
	"testing"
	"time"
)

func TestLoadFromEnvDefaultsAndOverrides(t *testing.T) {
	t.Setenv("GATEWAY_ID", "gw-test-1")
	t.Setenv("GATEWAY_MTLS_ADDR", ":18443")
	t.Setenv("GATEWAY_INTERNAL_GRPC_ADDR", ":19443")
	t.Setenv("GATEWAY_INTERNAL_ADVERTISE_ADDR", "")
	t.Setenv("GATEWAY_WS_ADDR", ":18090")
	t.Setenv("TENON_GATEWAY_INTERNAL_SECRET", "top-secret")
	t.Setenv("TENON_PANEL_INTERNAL_URL", "http://panel.local:8000/")
	t.Setenv("GATEWAY_TELEMETRY_BATCH_SIZE", "250")
	t.Setenv("GATEWAY_TELEMETRY_FLUSH_INTERVAL", "2s")
	t.Setenv("GATEWAY_ROUTE_TTL", "120")
	t.Setenv("GATEWAY_WS_ALLOWED_ORIGINS", "https://a.example.com, https://b.example.com")

	cfg := LoadFromEnv()
	if cfg.GatewayID != "gw-test-1" {
		t.Fatalf("unexpected GatewayID: %q", cfg.GatewayID)
	}
	if cfg.MTLSAddr != ":18443" {
		t.Fatalf("unexpected MTLSAddr: %q", cfg.MTLSAddr)
	}
	if cfg.InternalAdvertiseAddr != "127.0.0.1:19443" {
		t.Fatalf("unexpected InternalAdvertiseAddr: %q", cfg.InternalAdvertiseAddr)
	}
	if cfg.WSAddr != ":18090" {
		t.Fatalf("unexpected WSAddr: %q", cfg.WSAddr)
	}
	if cfg.InternalSecret != "top-secret" {
		t.Fatalf("unexpected InternalSecret: %q", cfg.InternalSecret)
	}
	if cfg.PanelInternalURL != "http://panel.local:8000" {
		t.Fatalf("unexpected PanelInternalURL: %q", cfg.PanelInternalURL)
	}
	if cfg.TelemetryBatchSize != 250 {
		t.Fatalf("unexpected TelemetryBatchSize: %d", cfg.TelemetryBatchSize)
	}
	if cfg.TelemetryFlushInterval != 2*time.Second {
		t.Fatalf("unexpected TelemetryFlushInterval: %v", cfg.TelemetryFlushInterval)
	}
	if cfg.RouteTTL != 120*time.Second {
		t.Fatalf("unexpected RouteTTL: %v", cfg.RouteTTL)
	}
	if len(cfg.WSAllowedOrigins) != 2 || cfg.WSAllowedOrigins[1] != "https://b.example.com" {
		t.Fatalf("unexpected WSAllowedOrigins: %v", cfg.WSAllowedOrigins)
	}
}
