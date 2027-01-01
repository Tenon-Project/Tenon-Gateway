package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

// RelaySourceGatewayHeader 是 relay 调用方声明自身网关身份（gateway ID）的请求头。
const RelaySourceGatewayHeader = "x-tenon-source-gateway-id"

var relayGatewayIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// RelayGatewayURI 标识一个被授权的网关副本。relay CA 专用于网关，
// 与节点 CA、面板公开 TLS 信任链相互独立。
func RelayGatewayURI(id string) (*url.URL, error) {
	if !relayGatewayIDPattern.MatchString(id) || id == "." || id == ".." {
		return nil, errors.New("invalid gateway identity")
	}
	return &url.URL{Scheme: "spiffe", Host: "tenon", Path: "/gateway/" + id}, nil
}

// verifyRelayIdentity 校验证书恰好携带一个与期望网关身份完全一致的 SPIFFE URI SAN。
func verifyRelayIdentity(cert *x509.Certificate, gatewayID string) error {
	expected, err := RelayGatewayURI(gatewayID)
	if err != nil {
		return err
	}
	if cert == nil || len(cert.URIs) != 1 || cert.URIs[0].String() != expected.String() {
		return errors.New("relay certificate gateway identity mismatch")
	}
	return nil
}

// LoadRelayTLS 加载分离的服务端/客户端 TLS 配置；两者都要求来自显式 relay CA
// 的已校验证书，且证书必须编码 selfID 的网关身份。
func LoadRelayTLS(selfID, caFile, certFile, keyFile string) (*tls.Config, *tls.Config, error) {
	if caFile == "" || certFile == "" || keyFile == "" {
		return nil, nil, errors.New("relay TLS requires CA, certificate and key")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read relay CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, nil, errors.New("invalid relay CA")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load relay certificate: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, nil, errors.New("empty relay certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	if err := verifyRelayIdentity(leaf, selfID); err != nil {
		return nil, nil, err
	}
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		intermediate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		intermediates.AddCert(intermediate)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return nil, nil, fmt.Errorf("relay certificate chain / usage invalid: %w", err)
		}
	}
	server := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	}
	client := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		RootCAs: pool,
	}
	return server, client, nil
}

// RelayClientTLS 在 Go 校验通告地址的主机名与信任链之后，追加精确的副本身份校验。
// 禁止任何 skip-verify 配置。
func RelayClientTLS(base *tls.Config, expectedGatewayID string) (*tls.Config, error) {
	if base == nil || base.InsecureSkipVerify || base.RootCAs == nil || len(base.Certificates) == 0 || base.MinVersion < tls.VersionTLS13 {
		return nil, errors.New("mutually authenticated relay TLS is not configured")
	}
	if _, err := RelayGatewayURI(expectedGatewayID); err != nil {
		return nil, err
	}
	cfg := base.Clone()
	previous := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if previous != nil {
			if err := previous(cs); err != nil {
				return err
			}
		}
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
			return errors.New("unverified relay peer certificate")
		}
		return verifyRelayIdentity(cs.PeerCertificates[0], expectedGatewayID)
	}
	return cfg, nil
}

// VerifyRelayCaller 把请求头声明的来源网关 ID 绑定到已认证的 TLS 对端证书。
// 仅靠集群共享密钥不构成对端身份。
func VerifyRelayCaller(ctx context.Context) error {
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return errors.New("relay caller lacks TLS identity")
	}
	info, ok := pr.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.PeerCertificates) == 0 {
		return errors.New("relay caller lacks verified client certificate")
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return errors.New("relay source identity missing")
	}
	ids := md.Get(RelaySourceGatewayHeader)
	if len(ids) != 1 {
		return errors.New("relay source identity must be unique")
	}
	return verifyRelayIdentity(info.State.PeerCertificates[0], ids[0])
}
