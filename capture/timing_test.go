package capture

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func captureWithTiming(t *testing.T, count int) (*Proxy, *Store, string) {
	t.Helper()
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello")
	}))
	t.Cleanup(origin.Close)
	client := clientThrough(t, p)
	for i := 0; i < count; i++ {
		resp, err := client.Get(origin.URL + "/phase")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	return p, store, origin.URL
}

// httptrace events must come from the real upstream hop. A fresh connection
// reports TCP, reused connections report Reused and no handshake phases.
func TestTimingTracesRealUpstreamPhases(t *testing.T) {
	_, store, _ := captureWithTiming(t, 3)
	recs := store.Snapshot()
	if len(recs) != 3 {
		t.Fatalf("captured %d sessions, want 3", len(recs))
	}
	first := recs[0].Timing
	if first == nil || first.Connect <= 0 || first.Reused {
		t.Fatalf("first request has no connection phase: %+v", first)
	}
	if first.TTFB() <= 0 || first.Wait <= 0 || first.Total() <= first.TTFB() {
		t.Fatalf("first request phases are inconsistent: %+v", first)
	}
	if got := float64(recs[0].Duration.Microseconds()) / 1000; !near(first.Total(), got, 0.5) {
		t.Fatalf("Total %.3f does not match Duration %.3f", first.Total(), got)
	}
	for i := 1; i < len(recs); i++ {
		tm := recs[i].Timing
		if tm == nil || !tm.Reused || tm.Connect != 0 || tm.TLS != 0 || tm.DNS != 0 {
			t.Fatalf("#%d reused connection reported handshake phases: %+v", recs[i].ID, tm)
		}
		if tm.Send <= 0 || tm.Wait <= 0 {
			t.Fatalf("#%d missing send/wait phases: %+v", recs[i].ID, tm)
		}
	}
}

func near(a, b, tol float64) bool {
	d := a - b
	return d <= tol && d >= -tol
}

// A rule-synthesised response never made an upstream hop, so the Timeline
// must stay empty instead of showing invented phases.
func TestRuleResponseHasNoInventedTiming(t *testing.T) {
	p, store := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "block", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/blocked"}, Status: 403, Body: "no",
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := clientThrough(t, p).Get("http://example.com/blocked")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Timing != nil {
		t.Fatalf("local rule response got a fake trace: %+v", recs)
	}
}

// JSON export/import and HAR export/import must both preserve the breakdown.
func TestTimingSurvivesJSONAndHARRoundTrips(t *testing.T) {
	_, store, _ := captureWithTiming(t, 1)
	recs := store.Snapshot()
	want := recs[0].Timing
	if want == nil {
		t.Fatal("fixture produced no timing")
	}
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "sessions.json")
	if _, err := store.ExportJSON(jsonPath); err != nil {
		t.Fatal(err)
	}
	fresh := NewStore()
	if _, err := fresh.ImportJSON(jsonPath); err != nil {
		t.Fatal(err)
	}
	got := fresh.Snapshot()[0].Timing
	if got == nil || !near(got.TTFB(), want.TTFB(), 0.001) || got.Reused != want.Reused {
		t.Fatalf("JSON round-trip lost timing: %+v want %+v", got, want)
	}

	harPath := filepath.Join(dir, "sessions.har")
	if _, err := store.ExportHAR(harPath); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(harPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Log struct {
			Entries []struct {
				Timings harTimings `json:"timings"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ht := doc.Log.Entries[0].Timings
	if ht.Connect <= 0 || ht.Send <= 0 || ht.Wait <= 0 || ht.Receive <= 0 {
		t.Fatalf("HAR timings were not split into phases: %+v", ht)
	}
	parsed, err := ParseHAR(harPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed[0].Timing; got == nil || !near(got.TTFB(), want.TTFB(), 0.01) {
		t.Fatalf("HAR round-trip lost timing: %+v want %+v", got, want)
	}
}

// ReplayCustom is a separate outbound path; it needs its own trace.
func TestReplayCustomRecordsTiming(t *testing.T) {
	p, store, originURL := captureWithTiming(t, 0)
	spec := ReplaySpec{Method: "GET", URL: originURL + "/replayed"}
	id, err := p.ReplayCustom(spec)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := store.Get(id)
	if !ok || r.Source != "replay" || r.Timing == nil || r.Timing.TTFB() <= 0 {
		t.Fatalf("replay produced no phase trace: %+v", r)
	}
}

func TestTimingFromHARZeroPhases(t *testing.T) {
	if got := timingFromHAR(harTimings{}); got != nil {
		t.Fatalf("all-zero HAR timings produced %+v", got)
	}
}
