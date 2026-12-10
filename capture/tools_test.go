package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNetworkToolsStripBothHalves(t *testing.T) {
	var seen http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		w.Header().Set("Cache-Control", "max-age=600")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Add("Set-Cookie", "sid=1; Path=/")
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(origin.Close)
	p, store := newLoopbackProxy(t)
	p.SetTools(true, true)
	if got := p.Tools(); len(got) != 2 || got[0] != ToolNoCaching || got[1] != ToolBlockCookies {
		t.Fatalf("Tools() = %v", got)
	}

	client := clientThrough(t, p)
	req, _ := http.NewRequest("GET", origin.URL+"/tools", nil)
	req.Header.Set("If-None-Match", `"v1"`)
	req.Header.Set("If-Modified-Since", "Wed, 21 Oct 2015 07:28:00 GMT")
	req.Header.Set("Cookie", "sid=secret")
	req.Header.Set("X-Keep", "yes")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("tools changed the body: %q", body)
	}
	for k, v := range map[string]string{
		"If-None-Match": "", "If-Modified-Since": "", "Cookie": "",
		"Cache-Control": "no-cache", "Pragma": "no-cache", "X-Keep": "yes",
	} {
		if got := seen.Get(k); got != v {
			t.Errorf("upstream request %s = %q, want %q", k, got, v)
		}
	}
	for k, v := range map[string]string{
		"ETag": "", "Set-Cookie": "", "Cache-Control": "no-store, no-cache, must-revalidate",
		"Pragma": "no-cache", "Expires": "0",
	} {
		if got := resp.Header.Get(k); got != v {
			t.Errorf("client response %s = %q, want %q", k, got, v)
		}
	}
	rec := store.Snapshot()[0]
	if len(rec.Tools) != 2 || rec.Tools[0] != ToolNoCaching {
		t.Errorf("record tools = %v", rec.Tools)
	}
	if !strings.Contains(rec.FilterText(), ToolNoCaching) {
		t.Errorf("tools not in FilterText: %q", rec.FilterText())
	}
}

func TestNetworkToolsCanBeTurnedOffLive(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("Cookie")))
	}))
	t.Cleanup(origin.Close)
	p, store := newLoopbackProxy(t)
	p.SetNoCaching(true)
	if !p.NoCaching() || p.BlockCookies() {
		t.Fatal("individual setters disagree with getters")
	}
	p.SetBlockCookies(true)
	if !p.BlockCookies() {
		t.Fatal("SetBlockCookies had no effect")
	}
	client := clientThrough(t, p)
	req, _ := http.NewRequest("GET", origin.URL+"/c", nil)
	req.Header.Set("Cookie", "a=1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "" {
		t.Fatalf("cookie reached the origin: %q", body)
	}
	p.SetTools(false, false)
	if p.NoCaching() || p.BlockCookies() || len(p.Tools()) != 0 {
		t.Fatal("SetTools(false,false) did not clear both toggles")
	}
	req2, _ := http.NewRequest("GET", origin.URL+"/c2", nil)
	req2.Header.Set("Cookie", "b=2")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body2) != "b=2" {
		t.Fatalf("tools still active after being disabled: %q", body2)
	}
	if recs := store.Snapshot(); len(recs) != 2 || len(recs[1].Tools) != 0 {
		t.Errorf("tools recorded on a disabled exchange: %+v", recs)
	}
}

func TestToolsSurviveJSONRoundTrip(t *testing.T) {
	store := NewStore()
	store.Add(&Record{
		Method: "GET", Host: "api.example.com", Status: "200",
		Tools: []string{ToolNoCaching, ToolBlockCookies},
	})
	dir := t.TempDir()
	path := dir + "/sessions.json"
	if _, err := store.ExportJSON(path); err != nil {
		t.Fatal(err)
	}
	fresh := NewStore()
	if _, err := fresh.ImportJSON(path); err != nil {
		t.Fatal(err)
	}
	recs := fresh.Snapshot()
	if len(recs) != 1 || len(recs[0].Tools) != 2 || recs[0].Tools[1] != ToolBlockCookies {
		t.Fatalf("tools lost on round trip: %+v", recs)
	}
}
