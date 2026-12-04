package capture

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestMITMNegotiatesHTTP2(t *testing.T) {
	p, store, ca := newMITMProxy(t)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"h2":true,"path":%q}`, r.URL.Path)
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CACertPEM())
	proxyURL, _ := url.Parse("http://" + p.ListenAddr())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{RootCAs: pool},
		},
		Timeout: 10 * time.Second,
	}
	resp, err := client.Get(origin.URL + "/h2")
	if err != nil {
		t.Fatalf("HTTP/2 GET through MITM proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"h2":true`) {
		t.Fatalf("client saw %d %q", resp.StatusCode, body)
	}
	if resp.Proto != "HTTP/2.0" {
		t.Errorf("client-side protocol = %q, want HTTP/2.0", resp.Proto)
	}
	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 h2 session, got %d: %+v", len(recs), recs)
	}
	r := recs[0]
	if r.Proto != "HTTP/2.0" || r.MITM != true || r.Scheme != "https" {
		t.Errorf("h2 session metadata wrong: %+v", r)
	}
	if r.Path != "/h2" || r.Status != "200" || !strings.Contains(r.RespBody, `"h2":true`) {
		t.Errorf("h2 request/response not captured: %+v", r)
	}
}

func TestH2CPriorKnowledge(t *testing.T) {
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "origin-path=%s", r.URL.Path)
	}))
	defer origin.Close()

	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	tr := &http2.Transport{AllowHTTP: true}
	cc, err := tr.NewClientConn(conn)
	if err != nil {
		t.Fatalf("open h2c client conn: %v", err)
	}
	req, _ := http.NewRequest("GET", origin.URL+"/h2c", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("h2c RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "origin-path=/h2c" {
		t.Errorf("h2c client saw %d %q", resp.StatusCode, body)
	}
	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 h2c session, got %d: %+v", len(recs), recs)
	}
	if recs[0].Proto != "HTTP/2.0" || recs[0].Path != "/h2c" || recs[0].Status != "200" {
		t.Errorf("h2c session not captured correctly: %+v", recs[0])
	}
}

func TestH2ForbiddenHeadersAreFiltered(t *testing.T) {
	forbidden := []string{"Connection", "Keep-Alive", "Proxy-Connection", "Transfer-Encoding", "Upgrade"}
	for _, k := range forbidden {
		if !h2ForbiddenHeader(k) {
			t.Errorf("%q should be filtered on an h2 stream", k)
		}
	}
	for _, k := range []string{"Content-Type", "Cache-Control", "Date"} {
		if h2ForbiddenHeader(k) {
			t.Errorf("%q must survive on an h2 stream", k)
		}
	}
}
