package capture

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func manyBypassHosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("host%d.example.com", i)
	}
	return out
}

// The external proxy is a second, real Proxy on a loopback port. Chaining to
// it proves the whole path (transport callback, CONNECT dial, records) rather
// than a stub that only checks a getter.
func upstreamChain(t *testing.T, cfg UpstreamConfig) (*Proxy, *Store, *Store) {
	t.Helper()
	upstream, upstreamStore := newLoopbackProxy(t)
	p, store := newLoopbackProxy(t)
	cfg.URL = strings.Replace(cfg.URL, "$UPSTREAM", "http://"+upstream.ListenAddr(), 1)
	if err := p.SetUpstream(cfg); err != nil {
		t.Fatalf("SetUpstream(%+v): %v", cfg, err)
	}
	return p, store, upstreamStore
}

func TestUpstreamHTTPTrafficUsesExternalProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "through-the-chain")
	}))
	defer origin.Close()

	p, store, upstreamStore := upstreamChain(t, UpstreamConfig{
		Enabled: true, URL: "$UPSTREAM",
	})
	resp, err := clientThrough(t, p).Get(origin.URL + "/chained")
	if err != nil {
		t.Fatalf("GET through chained proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "through-the-chain" {
		t.Fatalf("body = %q", body)
	}
	if len(store.Snapshot()) == 0 {
		t.Error("local proxy did not capture the exchange")
	}
	recs := upstreamStore.Snapshot()
	if len(recs) == 0 {
		t.Fatal("external proxy saw no traffic: the upstream hop went DIRECT")
	}
	u, _ := url.Parse(origin.URL)
	if recs[0].Host != u.Host {
		t.Errorf("external proxy recorded host %q, want %q", recs[0].Host, u.Host)
	}
	if got := p.Status(); got.Upstream.Kind() != "HTTP" || got.UpstreamState != "未检测" {
		t.Errorf("status before probe = %+v", got)
	}
	if err := p.ProbeUpstream(); err != nil {
		t.Fatalf("live external proxy reported unreachable: %v", err)
	}
	if got := p.Status(); got.UpstreamState != "可达" || got.StateLabel() != "监听中" {
		t.Errorf("status after probe = %+v", got)
	}
}

func TestUpstreamBypassGoesDirect(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "direct")
	}))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)

	p, store, upstreamStore := upstreamChain(t, UpstreamConfig{
		Enabled: true, URL: "$UPSTREAM", Bypass: []string{u.Hostname()},
	})
	resp, err := clientThrough(t, p).Get(origin.URL + "/bypassed")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if len(store.Snapshot()) == 0 {
		t.Error("local proxy did not capture the bypassed exchange")
	}
	if n := len(upstreamStore.Snapshot()); n != 0 {
		t.Errorf("external proxy saw %d sessions; bypassed host must go DIRECT", n)
	}
}

func TestUpstreamCONNECTTunnelUsesExternalProxy(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "tls-through-chain")
	}))
	defer origin.Close()

	p, store, upstreamStore := upstreamChain(t, UpstreamConfig{Enabled: true, URL: "$UPSTREAM"})
	proxyURL, _ := url.Parse("http://" + p.ListenAddr())
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	resp, err := client.Get(origin.URL + "/secure")
	if err != nil {
		t.Fatalf("HTTPS through chained proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "tls-through-chain" {
		t.Fatalf("body = %q", body)
	}
	if len(upstreamStore.Snapshot()) == 0 {
		t.Fatal("opaque CONNECT tunnel bypassed the external proxy")
	}
	var tunnel bool
	for _, r := range store.Snapshot() {
		if r.Tunnel {
			tunnel = true
		}
	}
	if !tunnel {
		t.Error("local proxy did not record the CONNECT tunnel")
	}
}

func TestUpstreamConfigValidation(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	cases := []struct {
		name string
		cfg  UpstreamConfig
		ok   bool
	}{
		{"disabled with stale url", UpstreamConfig{URL: "nonsense"}, true},
		{"blank url", UpstreamConfig{Enabled: true}, false},
		{"unknown scheme", UpstreamConfig{Enabled: true, URL: "ftp://host:21"}, false},
		{"missing host", UpstreamConfig{Enabled: true, URL: "http://:8080"}, false},
		{"missing port", UpstreamConfig{Enabled: true, URL: "http://10.0.0.1"}, false},
		{"path", UpstreamConfig{Enabled: true, URL: "http://10.0.0.1:8080/path"}, false},
		{"self loop", UpstreamConfig{Enabled: true, URL: "http://" + p.ListenAddr()}, false},
		{"valid socks5", UpstreamConfig{Enabled: true, URL: "socks5://user:pass@10.0.0.1:1080"}, true},
		{"valid https", UpstreamConfig{Enabled: true, URL: "https://10.0.0.1:8443"}, true},
		{"too many bypass", UpstreamConfig{Enabled: true, URL: "http://10.0.0.1:8080",
			Bypass: manyBypassHosts(maxUpstreamBypass + 1)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := p.SetUpstream(tc.cfg)
			if (err == nil) != tc.ok {
				t.Fatalf("SetUpstream error = %v, ok = %v", err, tc.ok)
			}
		})
	}
	p.SetUpstream(UpstreamConfig{Enabled: true, URL: "socks5://user:secret@10.0.0.1:1080",
		Bypass: []string{" *.example.com ", "localhost", "localhost"}})
	got := p.Upstream()
	if got.Kind() != "SOCKS5" || got.ShortURL() != "socks5://10.0.0.1:1080" {
		t.Errorf("kind/short = %q / %q (password leaked?)", got.Kind(), got.ShortURL())
	}
	if strings.Contains(got.ShortURL(), "secret") {
		t.Error("upstream credentials leaked into the status label")
	}
	if len(got.Bypass) != 2 || got.Bypass[0] != "*.example.com" {
		t.Errorf("bypass not cleaned/deduped: %v", got.Bypass)
	}
}

func TestUpstreamStatusAndProbe(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	if got := p.Status(); got.Upstream.Kind() != "直连" || got.UpstreamState != "直连" {
		t.Fatalf("default status = %+v", got)
	}
	if err := p.ProbeUpstream(); err != nil {
		t.Fatalf("DIRECT probe should be a no-op: %v", err)
	}
	// Port 1 on loopback has no listener; use a definitely-closed address.
	if err := p.SetUpstream(UpstreamConfig{Enabled: true, URL: "http://127.0.0.1:1"}); err != nil {
		// Self-loop guard only applies to the proxy's own port, not :1.
		t.Fatal(err)
	}
	if got := p.Status(); got.UpstreamState != "未检测" {
		t.Errorf("unprobed status = %+v", got)
	}
	if err := p.ProbeUpstream(); err == nil {
		t.Error("closed upstream port reported reachable")
	}
	if got := p.Status(); got.UpstreamState != "不可达" || got.UpstreamError == "" {
		t.Errorf("failed probe status = %+v", got)
	}
	if err := p.SetUpstream(UpstreamConfig{Enabled: false, URL: "http://127.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	if got := p.Status(); got.UpstreamState != "直连" {
		t.Errorf("disabled chain kept stale probe state: %+v", got)
	}
}

// Changing the chain while requests are in flight must not race the
// transport's Proxy callback; this test is meaningful under -race.
func TestUpstreamRuntimeChangeIsRaceFree(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer origin.Close()
	upstream, _ := newLoopbackProxy(t)
	p, _ := newLoopbackProxy(t)
	client := clientThrough(t, p)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Get(origin.URL + "/race")
			if err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			on := i%2 == 0
			if err := p.SetUpstream(UpstreamConfig{
				Enabled: on, URL: "http://" + upstream.ListenAddr(),
			}); err != nil {
				t.Errorf("SetUpstream: %v", err)
			}
			_ = p.Status()
		}
	}()
	wg.Wait()
}
