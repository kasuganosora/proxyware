package capture

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testPKI{caCert: cert, caKey: key}
}

func (k testPKI) issue(t *testing.T, dir, name string, server bool) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.KeyUsageDigitalSignature
	ext := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if server {
		ext = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: usage, ExtKeyUsage: ext,
		DNSNames: []string{name}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, k.caCert, &key.PublicKey, k.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, name+"-cert.pem")
	keyPath := filepath.Join(dir, name+"-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func (k testPKI) mtlsServer(t *testing.T, dir string, seen chan string) *httptest.Server {
	t.Helper()
	serverCert, serverKey := k.issue(t, dir, "localhost", true)
	pair, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(k.caCert)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			select {
			case seen <- r.TLS.PeerCertificates[0].Subject.CommonName:
			default:
			}
		}
		_, _ = w.Write([]byte("mtls-ok"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// The real handshake proves the certificate is selected through the TLS
// callback's context, not merely registered on the proxy.
func TestClientCertIsPresentedOnRealTLSHandshake(t *testing.T) {
	dir := t.TempDir()
	pki := newTestPKI(t)
	clientCert, clientKey := pki.issue(t, dir, "client-a", false)
	seen := make(chan string, 4)
	srv := pki.mtlsServer(t, dir, seen)

	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.SetClientCerts([]ClientCertRule{{Host: "127.0.0.1", CertFile: clientCert, KeyFile: clientKey}}); err != nil {
		t.Fatal(err)
	}
	// The source uses a private CA; the client-side check is relaxed the same
	// way -insecure-upstream does, without disabling client certificate use.
	if err := p.SetInsecureUpstream(true); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, srv.URL, nil)
	req = req.WithContext(withClientCertHost(req.Context(), req.URL.Host))
	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("mTLS round trip failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "mtls-ok" {
		t.Fatalf("body = %q", body)
	}
	select {
	case cn := <-seen:
		if cn != "client-a" {
			t.Errorf("server saw client cert %q, want client-a", cn)
		}
	default:
		t.Error("server saw no client certificate")
	}
	if got := p.Status().ClientCertsMatched; got == 0 {
		t.Error("status does not report that a client certificate was selected")
	}
}

// Full path: a client connects through the MITM proxy to an mTLS origin. The
// client certificate must be chosen by the host of the *upstream* hop.
func TestClientCertIsPresentedThroughTheMITMPipeline(t *testing.T) {
	dir := t.TempDir()
	pki := newTestPKI(t)
	clientCert, clientKey := pki.issue(t, dir, "client-pipeline", false)
	seen := make(chan string, 4)
	srv := pki.mtlsServer(t, dir, seen)

	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := p.SetInsecureUpstream(true); err != nil {
		t.Fatal(err)
	}
	if err := p.SetClientCerts([]ClientCertRule{{Host: "127.0.0.1", CertFile: clientCert, KeyFile: clientKey}}); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	proxyURL, _ := url.Parse("http://" + p.ListenAddr())
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}, Timeout: 10 * time.Second}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("MITM -> mTLS origin failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "mtls-ok" || resp.StatusCode != http.StatusOK {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	select {
	case cn := <-seen:
		if cn != "client-pipeline" {
			t.Errorf("origin saw client cert %q", cn)
		}
	default:
		t.Error("origin saw no client certificate through the proxy")
	}
	if got := p.Status().ClientCertsMatched; got == 0 {
		t.Error("MITM pipeline did not report a client certificate match")
	}
}

func TestClientCertRulesRejectInvalidAndDuplicateHosts(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dir := t.TempDir()
	pki := newTestPKI(t)
	cert, key := pki.issue(t, dir, "client-b", false)
	valid := []ClientCertRule{{Host: "*.example.com", CertFile: cert, KeyFile: key}}
	if err := p.SetClientCerts(valid); err != nil {
		t.Fatal(err)
	}
	before := p.ClientCerts()
	for _, bad := range [][]ClientCertRule{
		{{Host: "", CertFile: cert, KeyFile: key}},
		{{Host: "a.example.com", CertFile: cert, KeyFile: "/nonexistent"}},
		{{Host: "a", CertFile: cert, KeyFile: key}, {Host: "a", CertFile: cert, KeyFile: key}},
	} {
		if err := p.SetClientCerts(bad); err == nil {
			t.Errorf("accepted invalid rules %+v", bad)
		}
	}
	if got := p.ClientCerts(); len(got) != 1 || got[0].Host != before[0].Host {
		t.Errorf("failed validation changed live state: %+v", got)
	}
	if got := p.Status().ClientCerts; got != 1 {
		t.Errorf("status count = %d, want 1", got)
	}
}

func TestClientCertRulesRoundTripThroughConfigSet(t *testing.T) {
	dir := t.TempDir()
	pki := newTestPKI(t)
	cert, key := pki.issue(t, dir, "client-c", false)
	p := NewProxy("127.0.0.1:0", NewStore())
	cfg := p.Config()
	cfg.ClientCerts = []ClientCertRule{{Host: "*.example.com", CertFile: cert, KeyFile: key}}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var parsed ProxyConfig
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(parsed); err != nil {
		t.Fatal(err)
	}
	if got := p.ClientCerts(); len(got) != 1 || got[0].Host != "*.example.com" {
		t.Fatalf("config set did not restore the pair: %+v", got)
	}
	if p.Status().ClientCerts != 1 {
		t.Errorf("status does not report the pair: %+v", p.Status())
	}
	// Paths only: the key material must never enter a portable config set.
	if strings.Contains(string(data), "PRIVATE KEY") {
		t.Error("private key leaked into the exported config")
	}
	if _, ok := p.clientCertificateFor("api.example.com:443"); !ok {
		t.Error("wildcard rule did not match a host:port authority")
	}
}

// With one rule installed, the no-host fallback must not become "send it
// everywhere": a client certificate for an internal origin would otherwise
// be presented to any unrelated TLS server (e.g. a CONNECT hop whose context
// carries no host hint).
func TestClientCertSingleRuleDoesNotLeakToOtherHosts(t *testing.T) {
	dir := t.TempDir()
	pki := newTestPKI(t)
	cert, key := pki.issue(t, dir, "client-single", false)
	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.SetClientCerts([]ClientCertRule{{
		Host: "internal.example.com", CertFile: cert, KeyFile: key,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.clientCertificateFor("internal.example.com:443"); !ok {
		t.Error("matching host did not get the certificate")
	}
	if _, ok := p.clientCertificateFor("unrelated.example.net:443"); ok {
		t.Error("the only pair was presented to an unrelated host")
	}
	if _, ok := p.clientCertificateFor(""); !ok {
		t.Error("no-host fallback was lost for a single unambiguous pair")
	}
}

func TestClientCertContextHostKey(t *testing.T) {
	if got := clientCertHostFromContext(context.Background()); got != "" {
		t.Errorf("background context leaked a host: %q", got)
	}
	ctx := withClientCertHost(context.Background(), "example.com:443")
	if got := clientCertHostFromContext(ctx); got != "example.com:443" {
		t.Errorf("host = %q", got)
	}
	if maxClientCertRules <= 0 {
		t.Error("rule limit is not positive")
	}
}
