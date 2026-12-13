package capture

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
)

// ClientCertRule pairs a destination host with a certificate this process
// presents when that host asks for a client certificate (mTLS). Only file
// paths are stored: the private key never enters a config set, a log line or
// a status label. Host patterns reuse the wildcard semantics of the MITM
// scope, so "*.example.com" means the same thing everywhere.
type ClientCertRule struct {
	Host     string `json:"host"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

const maxClientCertRules = 16

type loadedClientCert struct {
	host string
	cert tls.Certificate
}

type clientCertState struct {
	mu     sync.RWMutex
	rules  []ClientCertRule
	loaded []loadedClientCert
	// matched counts how often a configured pair was selected for an upstream
	// TLS connection. A rule that never matches is otherwise indistinguishable
	// from a working one in the status line.
	matched atomic.Uint64
}

func (s *clientCertState) snapshotRules() []ClientCertRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]ClientCertRule(nil), s.rules...)
}

func validateClientCertRules(in []ClientCertRule) ([]ClientCertRule, []loadedClientCert, error) {
	if len(in) > maxClientCertRules {
		return nil, nil, fmt.Errorf("客户端证书过多（%d > %d）", len(in), maxClientCertRules)
	}
	rules := make([]ClientCertRule, 0, len(in))
	loaded := make([]loadedClientCert, 0, len(in))
	seen := make(map[string]bool)
	for i, r := range in {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" {
			return nil, nil, fmt.Errorf("第 %d 条客户端证书缺少主机", i+1)
		}
		if seen[host] {
			return nil, nil, fmt.Errorf("客户端证书主机 %q 重复", host)
		}
		seen[host] = true
		certFile, keyFile := strings.TrimSpace(r.CertFile), strings.TrimSpace(r.KeyFile)
		if certFile == "" || keyFile == "" {
			return nil, nil, fmt.Errorf("客户端证书 %q 缺少 cert_file / key_file", host)
		}
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("客户端证书 %q 加载失败: %w", host, err)
		}
		rules = append(rules, ClientCertRule{Host: host, CertFile: certFile, KeyFile: keyFile})
		loaded = append(loaded, loadedClientCert{host: host, cert: pair})
	}
	return rules, loaded, nil
}

// SetClientCerts validates and loads every pair before touching live state,
// so a typo in one file cannot leave the proxy with half a certificate set.
func (p *Proxy) SetClientCerts(in []ClientCertRule) error {
	rules, loaded, err := validateClientCertRules(in)
	if err != nil {
		return err
	}
	p.clientCerts.mu.Lock()
	p.clientCerts.rules, p.clientCerts.loaded = rules, loaded
	p.clientCerts.mu.Unlock()
	return nil
}

// ClientCerts returns detached copies for editors and config exports.
func (p *Proxy) ClientCerts() []ClientCertRule { return p.clientCerts.snapshotRules() }

func (p *Proxy) clientCertificateFor(host string) (*tls.Certificate, bool) {
	host = strings.ToLower(hostOnly(host))
	p.clientCerts.mu.RLock()
	defer p.clientCerts.mu.RUnlock()
	for _, l := range p.clientCerts.loaded {
		if mitmHostMatches(host, l.host) {
			cert := l.cert
			p.clientCerts.matched.Add(1)
			return &cert, true
		}
	}
	// A single configured pair is unambiguous when the TLS handshake carried
	// no host hint. Only that case may skip the host check: a known but
	// unrelated host must never receive a certificate meant for another origin.
	if host == "" && len(p.clientCerts.loaded) == 1 {
		cert := p.clientCerts.loaded[0].cert
		p.clientCerts.matched.Add(1)
		return &cert, true
	}
	return nil, false
}

// clientCertHostKey carries the upstream host through the request context to
// crypto/tls's GetClientCertificate callback. net/http passes the RoundTrip
// context into the TLS handshake, so the callback can select a pair per host
// without building one transport per destination.
type clientCertHostKey struct{}

func withClientCertHost(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, clientCertHostKey{}, host)
}

func clientCertHostFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(clientCertHostKey{}).(string)
	return v
}

// upstreamTLSConfig is shared by the transport and by TLS upstream CONNECT
// hops. SetInsecureUpstream replaces the config, so it must go through here to
// keep client-certificate selection alive.
func (p *Proxy) upstreamTLSConfig(insecure bool) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: insecure,
		MinVersion:         tls.VersionTLS12,
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			host := clientCertHostFromContext(info.Context())
			if cert, ok := p.clientCertificateFor(host); ok {
				return cert, nil
			}
			return &tls.Certificate{}, nil
		},
	}
}
