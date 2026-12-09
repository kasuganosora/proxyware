package capture

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The local /proxy.pac endpoint must not shadow a real origin path when the
// proxy is used as a forward proxy (absolute-form request URI).
func TestPACEndpointDoesNotShadowOriginPath(t *testing.T) {
	p, store := newLoopbackProxy(t)
	cfg, err := SystemProxyConfigFromAddr(p.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	p.EnablePAC(cfg)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin-pac")
	}))
	defer origin.Close()

	resp, err := clientThrough(t, p).Get(origin.URL + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "origin-pac" {
		t.Fatalf("GET /proxy.pac through the proxy returned %d %q, want 200 origin-pac",
			resp.StatusCode, body)
	}
	if strings.Contains(string(body), "FindProxyForURL") {
		t.Error("origin path was shadowed by the local PAC endpoint")
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Path != "/proxy.pac" || recs[0].RespBody != "origin-pac" {
		t.Errorf("forwarded request not captured: %+v", recs)
	}
}

// Operating systems fetch the PAC file directly from the proxy's own address
// (origin-form request URI); that path must keep working.
func TestPACEndpointServedDirectly(t *testing.T) {
	p, store := newLoopbackProxy(t)
	cfg, err := SystemProxyConfigFromAddr(p.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	p.EnablePAC(cfg)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get("http://" + p.ListenAddr() + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "FindProxyForURL") {
		t.Fatalf("direct PAC fetch returned %d %q", resp.StatusCode, body)
	}
	if recs := store.Snapshot(); len(recs) != 0 {
		t.Errorf("local PAC endpoint should not create a session: %+v", recs)
	}
}
