package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"tenon/gateway/internal/config"
	"tenon/gateway/internal/contract"
	"tenon/gateway/internal/events"
	"tenon/gateway/internal/internalrpc"
	"tenon/gateway/internal/pipbridge"
	"tenon/gateway/internal/pipproxy"
	"tenon/gateway/internal/pki"
	"tenon/gateway/internal/proxy"
	"tenon/gateway/internal/telemetry"
	"tenon/gateway/internal/tunnel"
	"tenon/gateway/internal/wsbridge"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg := config.LoadFromEnv()
	if cfg.InternalSecret == "" {
		slog.Warn("TENON_GATEWAY_INTERNAL_SECRET is empty; GatewayInternalService will reject all requests")
	}

	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		slog.Error("invalid REDIS_URL", "error", err)
		os.Exit(1)
	}
	rdb := redis.NewClient(redisOpts)
	defer rdb.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := rdb.Ping(pingCtx).Err(); err != nil {
		slog.Warn("redis ping failed during startup", "error", err)
	}
	pingCancel()

	evPub := events.NewPublisher(rdb, cfg.GatewayID)

	verifier := pki.NewVerifier(pki.Options{
		CACertPath:       cfg.CACertPath,
		TLSCertPath:      cfg.TLSCertPath,
		TLSKeyPath:       cfg.TLSKeyPath,
		PanelInternalURL: cfg.PanelInternalURL,
		InternalSecret:   cfg.InternalSecret,
		Redis:            rdb,
		CRLSyncInterval:  cfg.CRLSyncInterval,
		CAReloadInterval: cfg.CAReloadInterval,
	})
	if err := verifier.ReloadServerCertificate(); err != nil {
		slog.Error("failed to load server TLS certificate", "error", err)
		os.Exit(1)
	}
	if err := verifier.ReloadCA(ctx); err != nil {
		slog.Warn("initial CA reload returned warning", "error", err)
	}
	if err := verifier.SyncCRL(ctx); err != nil {
		slog.Warn("initial CRL sync returned warning", "error", err)
	}

	liveHub := telemetry.NewLiveHub()

	tunnelMgr := tunnel.NewManager(tunnel.Options{
		GatewayID:             cfg.GatewayID,
		InternalAdvertiseAddr: cfg.InternalAdvertiseAddr,
		PanelInternalURL:      cfg.PanelInternalURL,
		InternalSecret:        cfg.InternalSecret,
		RouteTTL:              cfg.RouteTTL,
		MaxRecvMsgSize:        cfg.MaxRecvMsgSize,
		Redis:                 rdb,
		Events:                evPub,
		Verifier:              verifier,
		OnPresenceChange: func(cbCtx context.Context, nodeUUID string, online bool) {
			liveHub.PublishPresence(cbCtx, rdb, cfg.GatewayID, nodeUUID, online)
		},
	})
	verifier.SetRevokeHandler(tunnelMgr.Revoke)
	verifier.StartSyncLoops(ctx)

	ingestor := telemetry.NewIngestor(telemetry.Options{
		GatewayID:        cfg.GatewayID,
		TDengineURL:      cfg.TDengineURL,
		TDengineUser:     cfg.TDengineUser,
		TDenginePassword: cfg.TDenginePassword,
		TDengineDB:       cfg.TDengineDB,
		TDengineKeepDays: cfg.TDengineKeepDays,
		BatchSize:        cfg.TelemetryBatchSize,
		FlushInterval:    cfg.TelemetryFlushInterval,
		DegradedTTL:      cfg.TelemetryDegradedTTL,
		Redis:            rdb,
		Events:           evPub,
		LiveHub:          liveHub,
	})
	go ingestor.Start(ctx)

	proxyEng := proxy.NewEngine(tunnelMgr, cfg.NodeMaxInflight)
	go syncNodeMethodPolicies(ctx, cfg.PanelInternalURL, cfg.InternalSecret)

	tunnelGRPC := tunnel.NewGRPCServer(cfg.MaxRecvMsgSize)
	gatewayv1.RegisterNodeLifecycleServiceServer(tunnelGRPC, tunnelMgr)
	gatewayv1.RegisterNodeAsyncEventServiceServer(tunnelGRPC, tunnelMgr)
	gatewayv1.RegisterNodeTelemetryServiceServer(tunnelGRPC, ingestor)

	internalSrv := internalrpc.NewServer(cfg.InternalSecret, tunnelMgr, proxyEng, ingestor)
	internalGRPC := internalSrv.NewGRPCServer(cfg.MaxRecvMsgSize)

	wsSrv := wsbridge.NewServer(wsbridge.Options{
		GatewayID:         cfg.GatewayID,
		TerminalRecordDir: cfg.TerminalRecordDir,
		AllowedOrigins:    cfg.WSAllowedOrigins,
		Redis:             rdb,
		Tunnels:           tunnelMgr,
		LiveHub:           liveHub,
		Events:            evPub,
	})

	// pip 中央代理只读入口：GATEWAY_PIP_ADDR 留空即不启用（行为可预测，
	// 不影响既有节点控制通道）；策略视图全部经内部桥调 Panel。
	pipSrv := pipproxy.NewServer(pipproxy.ServerConfig{
		BasePath: cfg.PipBasePath,
		WaitPart: func(ctx context.Context, channel string) {
			sub := rdb.Subscribe(ctx, channel)
			defer sub.Close()
			select {
			case <-ctx.Done():
			case <-sub.Channel():
			case <-time.After(2 * time.Second):
			}
		},
		Provider: pipbridge.NewBridge(pipbridge.Config{
			PanelURL: cfg.PanelInternalURL,
			Secret:   cfg.InternalSecret,
		}),
		Resolver: pipbridge.NewBridge(pipbridge.Config{
			PanelURL: cfg.PanelInternalURL,
			Secret:   cfg.InternalSecret,
		}),
		ConcurrencyLimit: cfg.PipConcurrency,
		RequestTimeout:   cfg.PipRequestTimeout,
	})

	mtlsLn, err := net.Listen("tcp", cfg.MTLSAddr)
	if err != nil {
		slog.Error("failed to listen on mTLS addr", "addr", cfg.MTLSAddr, "error", err)
		os.Exit(1)
	}
	internalLn, err := net.Listen("tcp", cfg.InternalGRPCAddr)
	if err != nil {
		slog.Error("failed to listen on internal gRPC addr", "addr", cfg.InternalGRPCAddr, "error", err)
		os.Exit(1)
	}
	wsLn, err := net.Listen("tcp", cfg.WSAddr)
	if err != nil {
		slog.Error("failed to listen on WS addr", "addr", cfg.WSAddr, "error", err)
		os.Exit(1)
	}

	// pip 入口按需监听（零值关闭）；独立并发预算与超时已由 Server 封装
	var pipLn net.Listener
	if cfg.PipAddr != "" {
		pipLn, err = net.Listen("tcp", cfg.PipAddr)
		if err != nil {
			slog.Error("failed to listen on pip addr", "addr", cfg.PipAddr, "error", err)
			os.Exit(1)
		}
		slog.Info("pip proxy entry enabled", "pip_addr", cfg.PipAddr, "base_path", cfg.PipBasePath)
	}

	slog.Info("tenon-gateway started",
		"gateway_id", cfg.GatewayID,
		"mtls_addr", mtlsLn.Addr().String(),
		"internal_grpc_addr", internalLn.Addr().String(),
		"ws_addr", wsLn.Addr().String(),
	)

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := tunnelMgr.ServeListener(ctx, mtlsLn, tunnelGRPC); err != nil && ctx.Err() == nil {
			errCh <- err
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := internalGRPC.Serve(internalLn); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			errCh <- err
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := wsSrv.ListenAndServe(ctx, wsLn); err != nil && ctx.Err() == nil {
			errCh <- err
		}
	}()

	if pipLn != nil {
		pipHTTP := &http.Server{Handler: pipSrv.Handler()}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := pipHTTP.Serve(pipLn); err != nil && ctx.Err() == nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
		defer func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			_ = pipHTTP.Shutdown(shutdownCtx)
		}()
	}

	select {
	case <-ctx.Done():
		slog.Info("shutdown signal received")
	case srvErr := <-errCh:
		slog.Error("server exited with error", "error", srvErr)
		stop()
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer shutCancel()

	tunnelMgr.CloseAll(shutCtx)

	done := make(chan struct{})
	go func() {
		internalGRPC.GracefulStop()
		tunnelGRPC.GracefulStop()
		close(done)
	}()

	select {
	case <-done:
	case <-shutCtx.Done():
		internalGRPC.Stop()
		tunnelGRPC.Stop()
	}

	wg.Wait()
	slog.Info("tenon-gateway stopped cleanly")
}

func syncNodeMethodPolicies(ctx context.Context, panelURL, secret string) {
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	refresh := func() {
		if err := contract.FetchNodeMethodPolicies(client, panelURL, secret); err != nil {
			slog.Warn("node RPC policy refresh failed", "error", err)
		}
	}
	refresh()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}
