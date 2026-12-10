package capture

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestThrottlePresetsAndValidation(t *testing.T) {
	for _, p := range ThrottlePresets {
		if err := p.Value.Validate(); err != nil {
			t.Errorf("preset %s invalid: %v", p.Name, err)
		}
		for _, key := range []string{p.Name, p.Label, "  " + p.Name + "  "} {
			got, err := ParseThrottlePreset(key)
			if err != nil || got != p.Value {
				t.Errorf("ParseThrottlePreset(%q) = %+v, %v", key, got, err)
			}
		}
	}
	if _, err := ParseThrottlePreset("no-such-profile"); err == nil {
		t.Error("unknown preset was accepted")
	}
	for _, bad := range []Throttle{
		{Latency: -time.Millisecond}, {Latency: MaxThrottleLatency + time.Second},
		{BytesPerSecond: 1}, {BytesPerSecond: -100},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("invalid throttle %+v was accepted", bad)
		}
	}
	if (Throttle{}).Enabled() || (Throttle{}).Label() != "关闭" {
		t.Error("zero throttle should be disabled and labelled 关闭")
	}
	if (Throttle{Latency: 200 * time.Millisecond, BytesPerSecond: 50 * 1024}).Label() != "200ms · 50 KB/s" {
		t.Error("label should show both latency and bandwidth")
	}
}

func TestSetThrottleIsLiveAndValidated(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	if p.Throttle().Enabled() {
		t.Fatal("new proxy should have no throttling")
	}
	v := Throttle{Latency: 20 * time.Millisecond, BytesPerSecond: 10 * 1024}
	if err := p.SetThrottle(v); err != nil {
		t.Fatal(err)
	}
	if p.Throttle() != v || p.Throttle().String() == (Throttle{}).String() {
		t.Fatalf("getter/signature lost the live value: %+v", p.Throttle())
	}
	if err := p.SetThrottle(Throttle{Latency: time.Hour}); err == nil {
		t.Error("excessive latency was accepted")
	}
	if p.Throttle() != v {
		t.Error("a rejected SetThrottle changed the live value")
	}
}

func TestThrottleLatencyDelaysTheClientOnly(t *testing.T) {
	var upstreamAt atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAt.Store(time.Now().UnixNano())
		w.Write([]byte("ok"))
	}))
	t.Cleanup(origin.Close)
	p, store := newLoopbackProxy(t)
	if err := p.SetThrottle(Throttle{Latency: 150 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	client := clientThrough(t, p)
	start := time.Now()
	resp, err := client.Get(origin.URL + "/latency")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(start)
	if elapsed < 130*time.Millisecond {
		t.Fatalf("latency was not applied to the client: %v", elapsed)
	}
	if string(body) != "ok" {
		t.Fatalf("body changed under throttling: %q", body)
	}
	if at := time.Unix(0, upstreamAt.Load()); at.After(start.Add(20 * time.Millisecond)) {
		t.Errorf("latency delayed the upstream hop instead of only the client: origin at +%v",
			at.Sub(start))
	}
	rec := store.Snapshot()[0]
	if rec.Duration < 130*time.Millisecond {
		t.Errorf("record duration excluded the simulated latency: %v", rec.Duration)
	}
	if rec.Timing != nil && rec.Timing.Wait > 100 {
		t.Errorf("upstream Timeline absorbed the simulated latency: wait=%.1f", rec.Timing.Wait)
	}
}

func TestThrottleRatePacesBodyWithoutChangingBytes(t *testing.T) {
	payload := bytes.Repeat([]byte("payload-"), 4096) // 32 KiB
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "32768")
		w.Write(payload)
	}))
	t.Cleanup(origin.Close)
	p, store := newLoopbackProxy(t)
	// 32 KiB/s over a 32 KiB body must take about a second. Sleeping once per
	// exchange instead of pacing each chunk would finish immediately.
	if err := p.SetThrottle(Throttle{BytesPerSecond: 32 * 1024}); err != nil {
		t.Fatal(err)
	}
	client := clientThrough(t, p)
	start := time.Now()
	resp, err := client.Get(origin.URL + "/slow-body")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 800*time.Millisecond {
		t.Fatalf("bandwidth cap was not applied: %v", elapsed)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("throttling changed the forwarded bytes: got %d, want %d", len(body), len(payload))
	}
	if rec := store.Snapshot()[0]; rec.RespSize != len(payload) || rec.RespTrunc != true {
		t.Errorf("record size/truncation = %d/%v", rec.RespSize, rec.RespTrunc)
	}
}

func TestThrottleAppliesToRuleResponses(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "block all", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/blocked"}, Status: 403, Body: "blocked",
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.SetThrottle(Throttle{Latency: 120 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	client := clientThrough(t, p)
	start := time.Now()
	resp, err := client.Get("http://blocked.example.com/blocked")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("defer skipped the short-circuit rule response: %v", elapsed)
	}
}
