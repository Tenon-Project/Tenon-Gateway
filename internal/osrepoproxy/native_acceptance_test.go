//go:build osrepo_acceptance

package osrepoproxy_test

import (
	"net/http"
	"os"
	"tenon/gateway/internal/osrepobridge"
	"tenon/gateway/internal/osrepoproxy"
	"tenon/gateway/internal/pipbridge"
	"tenon/gateway/internal/pipproxy"
	"testing"
	"time"
)

// A loopback TLS entrance only, backed by the actual private Panel bridge and
// temporary RustFS. The address, storage and Panel are not configurable targets.
func TestServeManagedPip(t *testing.T) {
	cert, key, done := os.Getenv("OSREPO_FIXTURE_CERT"), os.Getenv("OSREPO_FIXTURE_KEY"), os.Getenv("OSREPO_FIXTURE_DONE")
	secret := os.Getenv("TENON_GATEWAY_INTERNAL_SECRET")
	if cert == "" || key == "" || done == "" || secret == "" {
		t.Skip("explicit isolated acceptance only")
	}
	bridge := pipbridge.NewBridge(pipbridge.Config{PanelURL: "http://127.0.0.1:19392", Secret: secret})
	mux := http.NewServeMux()
	pipproxy.NewServer(pipproxy.ServerConfig{BasePath: "/pip", Provider: bridge, Resolver: bridge, ConcurrencyLimit: 4, RequestTimeout: 15 * time.Second}).Register(mux)
	s := &http.Server{Addr: "127.0.0.1:19399", Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	go func() {
		for i := 0; i < 900; i++ {
			if _, e := os.Stat(done); e == nil {
				_ = s.Close()
				return
			}
			time.Sleep(time.Second)
		}
		_ = s.Close()
	}()
	if err := s.ListenAndServeTLS(cert, key); err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

func TestServeNativeClients(t *testing.T) {
	cert, key, done := os.Getenv("OSREPO_FIXTURE_CERT"), os.Getenv("OSREPO_FIXTURE_KEY"), os.Getenv("OSREPO_FIXTURE_DONE")
	secret := os.Getenv("TENON_GATEWAY_INTERNAL_SECRET")
	if cert == "" || key == "" || done == "" || secret == "" {
		t.Skip("explicit isolated acceptance only")
	}
	policy := osrepobridge.New("http://127.0.0.1:19392", secret)
	s := &http.Server{Addr: "127.0.0.1:19393", Handler: osrepoproxy.New(policy, "http://127.0.0.1:19484", 8, 20*time.Second), ReadHeaderTimeout: 3 * time.Second}
	go func() {
		for i := 0; i < 1200; i++ {
			if _, e := os.Stat(done); e == nil {
				_ = s.Close()
				return
			}
			time.Sleep(time.Second)
		}
		_ = s.Close()
	}()
	if err := s.ListenAndServeTLS(cert, key); err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}
