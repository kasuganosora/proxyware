package capture

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

// newLoopbackProxy starts a real proxy on an ephemeral loopback port.
func newLoopbackProxy(t *testing.T) (*Proxy, *Store) {
	t.Helper()
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	if err := p.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	t.Cleanup(func() { _ = p.Stop() })
	return p, store
}

func clientThrough(t *testing.T, p *Proxy) *http.Client {
	t.Helper()
	u, err := url.Parse("http://" + p.ListenAddr())
	if err != nil {
		t.Fatalf("bad proxy url: %v", err)
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
}

// A debugging proxy must never alter the bytes it forwards. The record keeps
// only a capped preview, but the client and the origin must see the full body.
func TestLargeResponseBodyIsForwardedInFull(t *testing.T) {
	p, store := newLoopbackProxy(t)
	payload := bytes.Repeat([]byte("x"), MaxBodyBytes*2+137)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	}))
	defer origin.Close()

	resp, err := clientThrough(t, p).Get(origin.URL + "/large")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	got, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("reading proxied body: %v", readErr)
	}
	if len(got) != len(payload) {
		t.Errorf("client received %d bytes, want %d", len(got), len(payload))
	}
	if !bytes.Equal(got, payload) {
		t.Error("proxied body bytes differ from the origin payload")
	}

	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 captured session, got %d", len(recs))
	}
	r := recs[0]
	if !r.RespTrunc {
		t.Error("record should mark the captured body as truncated")
	}
	if len(r.RespBody) != MaxBodyBytes {
		t.Errorf("captured preview is %d bytes, want %d", len(r.RespBody), MaxBodyBytes)
	}
	if r.RespSize != len(payload) {
		t.Errorf("recorded response size is %d, want full size %d", r.RespSize, len(payload))
	}
}

func TestLargeRequestBodyIsForwardedInFull(t *testing.T) {
	p, store := newLoopbackProxy(t)
	payload := bytes.Repeat([]byte("y"), MaxBodyBytes*2+91)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !bytes.Equal(body, payload) {
			http.Error(w, fmt.Sprintf("origin got %d bytes, want %d", len(body), len(payload)),
				http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, strconv.Itoa(len(body)))
	}))
	defer origin.Close()

	resp, err := clientThrough(t, p).Post(origin.URL+"/upload", "application/octet-stream",
		bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST through proxy: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("origin rejected the proxied request: %d %s", resp.StatusCode, got)
	}
	if string(got) != strconv.Itoa(len(payload)) {
		t.Errorf("origin saw %q bytes, want %d", got, len(payload))
	}

	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 captured session, got %d", len(recs))
	}
	if !recs[0].ReqTrunc {
		t.Error("record should mark the captured request body as truncated")
	}
	if len(recs[0].ReqBody) != MaxBodyBytes {
		t.Errorf("captured request preview is %d bytes, want %d", len(recs[0].ReqBody), MaxBodyBytes)
	}
}

func TestStoreSnapshotIsDetached(t *testing.T) {
	store := NewStore()
	id := store.Add(&Record{Method: "GET", Host: "example.com", Path: "/", Status: "..."})
	snap := store.Snapshot()
	snap[0].Status = "MUTATED"
	if got, _ := store.Get(id); got.Status != "..." {
		t.Errorf("snapshot leaked into the store: status = %q", got.Status)
	}
	store.Complete(id, func(r *Record) { r.Status = "200" })
	if got, _ := store.Get(id); got.Status != "200" {
		t.Errorf("Complete did not apply: status = %q", got.Status)
	}
}

func TestProxyRestart(t *testing.T) {
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	defer p.Stop()
	for i := 0; i < 2; i++ {
		if err := p.Start(); err != nil {
			t.Fatalf("start #%d: %v", i+1, err)
		}
		if !p.Running() {
			t.Fatalf("start #%d did not mark running", i+1)
		}
		if err := p.Stop(); err != nil {
			t.Fatalf("stop #%d: %v", i+1, err)
		}
		if p.Running() {
			t.Fatalf("stop #%d still running", i+1)
		}
	}
}
