package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"

	"tenon/gateway/internal/config"
	"tenon/gateway/internal/contract"
	"tenon/gateway/internal/events"
	"tenon/gateway/internal/internalrpc"
	"tenon/gateway/internal/pipbridge"
	"tenon/gateway/internal/osrepobridge"
	"tenon/gateway/internal/osrepoproxy"
	"tenon/gateway/internal/pipproxy"
	"tenon/gateway/internal/pki"
	"tenon/gateway/internal/proxy"
	"tenon/gateway/internal/serviceproxy"
	"tenon/gateway/internal/telemetry"
	"tenon/gateway/internal/tunnel"
	"tenon/gateway/internal/wsbridge"
	gatewayv1 "tenon/gateway/pkg/tenonproto/tenon/gateway/v1"
)

// main 是 tenon-gateway 进程入口：装配配置/PKI/Redis 后并行拉起节点 mTLS
// gRPC、内部 gRPC、WS 桥、可选 relay/pip/服务代理监听器，统一等待退出信号
// 并按 ShutdownTimeout 优雅停机（隧道全关 → gRPC 优雅停 → 超时强停）。
func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg := config.LoadFromEnv()
	if cfg.InternalSecret == "" {
		slog.Warn("TENON_GATEWAY_INTERNAL_SECRET is empty; GatewayInternalService will reject all requests")
	}

	// 旧版控制面 RPC 监听器保持独立。跨副本服务转发只由显式配置的
	// 专用 mTLS 监听器启用。
	var relayServerTLS, relayClientTLS *tls.Config
	if cfg.RelayAddr != "" || cfg.RelayAdvertiseAddr != "" || cfg.RelayCACertPath != "" || cfg.RelayTLSCertPath != "" || cfg.RelayTLSKeyPath != "" {
		if cfg.RelayAddr == "" || cfg.RelayAdvertiseAddr == "" || cfg.ServiceProxyAddr == "" || cfg.InternalSecret == "" {
			slog.Error("relay requires listen, advertise, service proxy and internal authentication configuration")
			os.Exit(1)
		}
		if _, _, err := net.SplitHostPort(cfg.RelayAdvertiseAddr); err != nil {
			slog.Error("invalid relay advertise address", "error", err)
			os.Exit(1)
		}
		var err error
		relayServerTLS, relayClientTLS, err = pki.LoadRelayTLS(cfg.GatewayID, cfg.RelayCACertPath, cfg.RelayTLSCertPath, cfg.RelayTLSKeyPath)
		if err != nil {
			slog.Error("relay TLS cannot be configured", "error", err)
			os.Exit(1)
		}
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
		RelayAdvertiseAddr:    cfg.RelayAdvertiseAddr,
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
		ResolveOwner:     tunnelMgr.ResolveTelemetryOwner,
	})
	go ingestor.Start(ctx)

	proxyEng := proxy.NewEngine(tunnelMgr, cfg.NodeMaxInflight)
	go syncNodeMethodPolicies(ctx, cfg.PanelInternalURL, cfg.InternalSecret)

	tunnelGRPC := tunnel.NewGRPCServer(cfg.MaxRecvMsgSize)
	gatewayv1.RegisterNodeLifecycleServiceServer(tunnelGRPC, tunnelMgr)
	gatewayv1.RegisterNodeAsyncEventServiceServer(tunnelGRPC, tunnelMgr)
	gatewayv1.RegisterNodeTelemetryServiceServer(tunnelGRPC, ingestor)

	internalSrv := internalrpc.NewServer(cfg.InternalSecret, tunnelMgr, proxyEng, ingestor)

	var svcProxySrv *serviceproxy.Server
	var svcState *serviceproxy.StateStore
	var svcNodeProxy *serviceproxy.NodeProxy
	if cfg.ServiceProxyAddr != "" {
		svcStreams := serviceproxy.NewStreamRegistry(serviceproxy.StreamLimits{
			MaxGlobal: cfg.ServiceProxyMaxGlobalStreams,
			MaxPlugin: cfg.ServiceProxyMaxPluginStreams,
			MaxNode:   cfg.ServiceProxyMaxNodeStreams,
		})
		svcState = serviceproxy.NewStateStore(
			cfg.GatewayID,
			cfg.PanelInternalURL,
			cfg.InternalSecret,
			svcStreams,
			rdb,
			nil,
			cfg.ServiceProxySyncInterval,
		)
		svcAuth := serviceproxy.NewAuthManager(serviceproxy.AuthOptions{
			PanelPublicURL:      cfg.PanelPublicURL,
			AllowedPanelOrigins: cfg.WSAllowedOrigins,
			Redis:               rdb,
		})
		svcDirect := serviceproxy.NewDirectTransport(serviceproxy.DirectTransportOptions{
			DialTimeout: cfg.ServiceProxyDialTimeout,
		})
		svcNodeProxy = serviceproxy.NewNodeProxy(serviceproxy.NodeProxyOptions{
			GatewayID:      cfg.GatewayID,
			InternalSecret: cfg.InternalSecret,
			Tunnels:        tunnelMgr,
			State:          svcState,
			PeerTLSConfig:  relayClientTLS,
			MaxRecvMsgSize: cfg.MaxRecvMsgSize,
		})
		svcRelay := serviceproxy.NewRelayServer(serviceproxy.RelayServerOptions{
			GatewayID: cfg.GatewayID,
			Tunnels:   tunnelMgr,
			State:     svcState,
			Streams:   svcStreams,
		})
		if relayServerTLS != nil {
			internalSrv.SetRelayServer(svcRelay)
		}
		svcProxySrv = serviceproxy.NewServer(serviceproxy.ServerOptions{
			GatewayID: cfg.GatewayID,
			State:     svcState,
			Auth:      svcAuth,
			Streams:   svcStreams,
			Direct:    svcDirect,
			Node:      svcNodeProxy,
		})
	}

	internalGRPC := internalSrv.NewGRPCServer(cfg.MaxRecvMsgSize)
	var relayGRPC *grpc.Server
	if relayServerTLS != nil {
		relayGRPC, err = internalSrv.NewRelayGRPCServer(cfg.MaxRecvMsgSize, relayServerTLS)
		if err != nil {
			slog.Error("relay GRPC configuration failed", "error", err)
			os.Exit(1)
		}
	}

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
	var relayLn net.Listener
	if relayGRPC != nil {
		relayLn, err = net.Listen("tcp", cfg.RelayAddr)
		if err != nil {
			slog.Error("relay listener failure", "error", err)
			os.Exit(1)
		}
		slog.Info("mutually authenticated gateway relay enabled", "addr", relayLn.Addr().String())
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

	var svcLn net.Listener
	if cfg.ServiceProxyAddr != "" {
		svcLn, err = net.Listen("tcp", cfg.ServiceProxyAddr)
		if err != nil {
			slog.Error("failed to listen on service proxy addr", "addr", cfg.ServiceProxyAddr, "error", err)
			os.Exit(1)
		}
		slog.Info("plugin service proxy entry enabled", "service_proxy_addr", svcLn.Addr().String())
	}

	slog.Info("tenon-gateway started",
		"gateway_id", cfg.GatewayID,
		"mtls_addr", mtlsLn.Addr().String(),
		"internal_grpc_addr", internalLn.Addr().String(),
		"ws_addr", wsLn.Addr().String(),
	)

	var wg sync.WaitGroup
	errCh := make(chan error, 5)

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

	if relayGRPC != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := relayGRPC.Serve(relayLn); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				errCh <- err
			}
		}()
	}

	if pipLn != nil {
		repoSrv := osrepoproxy.New(osrepobridge.New(cfg.PanelInternalURL,cfg.InternalSecret),os.Getenv("TENON_OS_REPO_STORAGE_ORIGIN"),cfg.PipConcurrency,cfg.PipRequestTimeout)
		pipHandler := pipSrv.Handler()
		repoMux := http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		    if strings.HasPrefix(r.URL.Path,"/apt/")||strings.HasPrefix(r.URL.Path,"/yum/")||strings.HasPrefix(r.URL.Path,"/apk/"){repoSrv.ServeHTTP(w,r);return}
		    pipHandler.ServeHTTP(w,r)
		})
		pipHTTP := &http.Server{Handler: repoMux, ReadHeaderTimeout: 10*time.Second}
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

	if svcLn != nil && svcProxySrv != nil && svcState != nil {
		go svcState.StartSyncLoop(ctx)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svcProxySrv.ListenAndServe(ctx, svcLn); err != nil && ctx.Err() == nil {
				errCh <- err
			}
		}()
		defer func() {
			if svcNodeProxy != nil {
				svcNodeProxy.Close()
			}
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
		if relayGRPC != nil {
			relayGRPC.GracefulStop()
		}
		internalGRPC.GracefulStop()
		tunnelGRPC.GracefulStop()
		close(done)
	}()

	select {
	case <-done:
	case <-shutCtx.Done():
		if relayGRPC != nil {
			relayGRPC.Stop()
		}
		internalGRPC.Stop()
		tunnelGRPC.Stop()
	}

	wg.Wait()
	slog.Info("tenon-gateway stopped cleanly")
}

// syncNodeMethodPolicies 每 10 秒从 Panel 拉取节点 RPC 方法策略快照并原子替换
// 活动策略集；单次刷新失败只告警不中断（下次重试）。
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
