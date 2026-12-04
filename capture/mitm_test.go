package capture

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newMITMProxy(t *testing.T) (*Proxy, *Store, *CertAuthority) {
	t.Helper()
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	// Upstream TLS settings must be applied before Start(): a live transport
	// is shared by in-flight RoundTrips.
	if err := p.SetInsecureUpstream(true); err != nil {
		t.Fatalf("configure upstream TLS: %v", err)
	}
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatalf("enable MITM: %v", err)
	}
	if err := p.Start(); err != nil {
		t.Fatalf("start MITM proxy: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop() })
	return p, store, p.CA()
}

func mitmClient(t *testing.T, p *Proxy, ca *CertAuthority, insecure bool) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CACertPEM()) {
		t.Fatal("CA PEM could not be parsed into a root pool")
	}
	u, err := url.Parse("http://" + p.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: &tls.Config{RootCAs: pool, InsecureSkipVerify: insecure},
		},
		Timeout: 10 * time.Second,
	}
}

func TestMITMDecryptsHTTPSSession(t *testing.T) {
	p, store, ca := newMITMProxy(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"secure":true,"path":%q}`, r.URL.Path)
	}))
	defer origin.Close()

	client := mitmClient(t, p, ca, false) // verifies our leaf against the local CA
	resp, err := client.Get(origin.URL + "/api/secure?k=1")
	if err != nil {
		t.Fatalf("HTTPS GET through MITM proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"secure":true`) {
		t.Fatalf("client saw %d %q", resp.StatusCode, body)
	}

	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 decrypted session, got %d: %+v", len(recs), recs)
	}
	r := recs[0]
	if !r.MITM || r.Tunnel {
		t.Errorf("session must be MITM=true, Tunnel=false: %+v", r)
	}
	if r.Scheme != "https" || r.Path != "/api/secure?k=1" || r.Method != "GET" {
		t.Errorf("decrypted request line is wrong: %+v", r)
	}
	if !strings.Contains(r.RespBody, `"secure":true`) {
		t.Errorf("response body was not captured in plaintext: %q", r.RespBody)
	}
	if r.Status != "200" || r.RespSize != len(body) {
		t.Errorf("response metadata wrong: status=%s size=%d want=%d", r.Status, r.RespSize, len(body))
	}
	if r.Proto != "HTTP/1.1" {
		t.Errorf("proto = %q", r.Proto)
	}
}

func TestMITMKeepAliveServesSeveralRequestsOnOneTunnel(t *testing.T) {
	p, store, ca := newMITMProxy(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "path=%s", r.URL.Path)
	}))
	defer origin.Close()
	client := mitmClient(t, p, ca, false)
	for _, path := range []string{"/one", "/two", "/three"} {
		resp, err := client.Get(origin.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "path="+path {
			t.Errorf("%s: body = %q", path, body)
		}
	}
	recs := store.Snapshot()
	if len(recs) != 3 {
		t.Fatalf("expected 3 decrypted sessions on one tunnel, got %d", len(recs))
	}
	for i, want := range []string{"/one", "/two", "/three"} {
		if recs[i].Path != want || !recs[i].MITM {
			t.Errorf("session %d = %+v, want path %s", i, recs[i], want)
		}
	}
}

func TestMITMBypassLeavesOpaqueTunnel(t *testing.T) {
	p, store, ca := newMITMProxy(t)
	p.SetMITMHosts(nil, []string{"127.0.0.1"})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "passthrough")
	}))
	defer origin.Close()
	// No CA is involved in a passthrough tunnel, so the client skips
	// verification against the origin's self-signed test certificate.
	resp, err := mitmClient(t, p, ca, true).Get(origin.URL + "/opaque")
	if err != nil {
		t.Fatalf("GET through bypassed tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "passthrough" {
		t.Errorf("body = %q", body)
	}
	recs := store.Snapshot()
	if len(recs) != 1 || !recs[0].Tunnel || recs[0].MITM {
		t.Errorf("bypassed CONNECT should stay an opaque tunnel: %+v", recs)
	}

	// A non-matching allow list has the same effect.
	p2, store2, ca2 := newMITMProxy(t)
	p2.SetMITMHosts([]string{"example.com"}, nil)
	resp2, err := mitmClient(t, p2, ca2, true).Get(origin.URL + "/opaque2")
	if err != nil {
		t.Fatalf("GET through allow-list-excluded tunnel: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if r := store2.Snapshot(); len(r) != 1 || !r[0].Tunnel {
		t.Errorf("allow list should exclude this host: %+v", r)
	}
}

func TestMITMRulesAndReplayWorkOnDecryptedTraffic(t *testing.T) {
	p, store, ca := newMITMProxy(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin-ok")
	}))
	defer origin.Close()

	// First request: capture a decrypted session and prove it is replayable
	// (the old build refused every CONNECT-derived session).
	client := mitmClient(t, p, ca, false)
	resp, err := client.Get(origin.URL + "/first")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	id := store.Snapshot()[0].ID
	replayID, err := p.ReplayID(id, nil)
	if err != nil {
		t.Fatalf("decrypted session must be replayable: %v", err)
	}
	replayed, _ := store.Get(replayID)
	if replayed.Source != "replay" || replayed.ReplayOf != id || replayed.Status != "200" {
		t.Errorf("replay record = %+v", replayed)
	}

	// Second request: a rule must fire on the decrypted path just as it does
	// on plain HTTP, proving both protocols share one exchange pipeline.
	if _, err := p.Rules.Upsert(Rule{
		Name: "解密后屏蔽", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/blocked"}, Status: 403, Body: "no",
	}); err != nil {
		t.Fatal(err)
	}
	resp2, err := client.Get(origin.URL + "/blocked")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != 403 || string(body2) != "no" {
		t.Errorf("rule did not fire on MITM path: %d %q", resp2.StatusCode, body2)
	}
	last := store.Snapshot()
	if len(last[len(last)-1].RuleHits) == 0 {
		t.Errorf("rule hit missing on MITM session: %+v", last[len(last)-1])
	}
}

func TestCertAuthorityIsReusedAndProtectsItsKey(t *testing.T) {
	dir := t.TempDir()
	ca, err := NewCertAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	first := ca.Fingerprint()
	keyPath := filepath.Join(dir, caKeyFile)
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0077 != 0 {
		t.Errorf("CA private key is readable by group/other: %o", perm)
	}
	again, err := NewCertAuthority(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint() != first {
		t.Error("reopening the CA directory regenerated the root certificate")
	}
	a, err := ca.CertificateFor("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ca.CertificateFor("example.com:8443")
	if a != b {
		t.Error("leaf certificates should be cached per bare hostname")
	}
	if a.Leaf == nil || len(a.Leaf.DNSNames) != 1 || a.Leaf.DNSNames[0] != "example.com" {
		t.Errorf("DNS SAN missing: %+v", a.Leaf)
	}
	ip, err := ca.CertificateFor("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if len(ip.Leaf.IPAddresses) != 1 || ip.Leaf.IPAddresses[0].String() != "127.0.0.1" {
		t.Errorf("IP SAN missing: %+v", ip.Leaf)
	}
	if !strings.Contains(ca.InstallGuide(), first) {
		t.Error("install guide does not print the fingerprint")
	}
}
