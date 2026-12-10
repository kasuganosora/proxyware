package capture

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// Throttle simulates network conditions on the client side of an exchange.
// Latency is applied before the response headers are written; BytesPerSecond
// paces the response body as it is streamed downstream. Both are properties
// of the debugging proxy's client connection, so upstream traces, recorded
// bodies and rule matching stay untouched.
type Throttle struct {
	Latency        time.Duration
	BytesPerSecond int
}

const (
	// Keep a bad configuration from hanging a connection indefinitely.
	MaxThrottleLatency = 30 * time.Second
	MinThrottleRate    = 1024 // 1 KiB/s
)

func (t Throttle) Enabled() bool { return t.Latency > 0 || t.BytesPerSecond > 0 }

// Presets are hand-written JSON, so a time.Duration's default nanosecond
// integer and Go-field keys ("Latency") are both wrong for this surface.
// latency_ms is the documented spelling; the old Go-field spelling is still
// accepted so presets exported before this fix stay loadable.
func (t Throttle) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		LatencyMS      int64 `json:"latency_ms,omitempty"`
		BytesPerSecond int   `json:"bytes_per_second,omitempty"`
	}{t.Latency.Milliseconds(), t.BytesPerSecond})
}

func (t *Throttle) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	allowed := map[string]bool{
		"latency_ms": true, "bytes_per_second": true,
		"Latency": true, "BytesPerSecond": true,
	}
	var unknown []string
	for k := range raw {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("节流配置存在未知字段 %v（请用 latency_ms / bytes_per_second）", unknown)
	}
	var doc struct {
		LatencyMS      int64 `json:"latency_ms"`
		BytesPerSecond int   `json:"bytes_per_second"`
		LegacyLatency  int64 `json:"Latency"`
		LegacyRate     int   `json:"BytesPerSecond"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	ms, rate := doc.LatencyMS, doc.BytesPerSecond
	// Legacy files stored time.Duration nanoseconds under "Latency".
	if _, ok := raw["latency_ms"]; !ok {
		ms = doc.LegacyLatency / int64(time.Millisecond)
	}
	if _, ok := raw["bytes_per_second"]; !ok {
		rate = doc.LegacyRate
	}
	next := Throttle{Latency: time.Duration(ms) * time.Millisecond, BytesPerSecond: rate}
	if err := next.Validate(); err != nil {
		return err
	}
	*t = next
	return nil
}

// String is a stable signature for GUI state polling, not a display label.
func (t Throttle) String() string {
	return fmt.Sprintf("%d|%d", t.Latency, t.BytesPerSecond)
}

func (t Throttle) Validate() error {
	if t.Latency < 0 {
		return fmt.Errorf("延迟不能为负")
	}
	if t.Latency > MaxThrottleLatency {
		return fmt.Errorf("延迟 %s 超过上限 %s", t.Latency, MaxThrottleLatency)
	}
	if t.BytesPerSecond < 0 || (t.BytesPerSecond > 0 && t.BytesPerSecond < MinThrottleRate) {
		return fmt.Errorf("带宽必须是 0（不限）或至少 %d B/s", MinThrottleRate)
	}
	return nil
}

// Label is the short, human-readable form used by the GUI button and the
// kernel-state text. It deliberately stays under ~12 glyphs.
func (t Throttle) Label() string {
	if !t.Enabled() {
		return "关闭"
	}
	var parts []string
	if t.Latency > 0 {
		parts = append(parts, t.Latency.Round(time.Millisecond).String())
	}
	if t.BytesPerSecond > 0 {
		parts = append(parts, fmt.Sprintf("%d KB/s", t.BytesPerSecond/1024))
	}
	return strings.Join(parts, " · ")
}

// ThrottlePreset is a named network condition. Proxyman/Charles offer these
// as one-click profiles; the GUI cycles them and the CLI takes -throttle.
type ThrottlePreset struct {
	Name  string
	Label string
	Value Throttle
}

var ThrottlePresets = []ThrottlePreset{
	{Name: "off", Label: "关闭", Value: Throttle{}},
	{Name: "4g", Label: "4G", Value: Throttle{Latency: 60 * time.Millisecond, BytesPerSecond: 900 * 1024}},
	{Name: "3g", Label: "3G", Value: Throttle{Latency: 200 * time.Millisecond, BytesPerSecond: 200 * 1024}},
	{Name: "slow-3g", Label: "慢速 3G", Value: Throttle{Latency: 400 * time.Millisecond, BytesPerSecond: 50 * 1024}},
	{Name: "edge", Label: "EDGE", Value: Throttle{Latency: 600 * time.Millisecond, BytesPerSecond: 20 * 1024}},
	{Name: "56k", Label: "56K", Value: Throttle{Latency: 300 * time.Millisecond, BytesPerSecond: 7 * 1024}},
}

// ParseThrottlePreset maps a preset name (or the Chinese GUI label) to its
// value. An unknown name is an error so a typo can never silently disable
// the intended simulation.
func ParseThrottlePreset(name string) (Throttle, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	for _, p := range ThrottlePresets {
		if key == p.Name || key == strings.ToLower(p.Label) {
			return p.Value, nil
		}
	}
	var names []string
	for _, p := range ThrottlePresets {
		names = append(names, p.Name)
	}
	return Throttle{}, fmt.Errorf("未知节流预设 %q（可选 %s）", name, strings.Join(names, "/"))
}

// SetThrottle changes the live network condition. In-flight exchanges read
// the value once, so a change only affects requests that have not yet passed
// runExchange's throttle hook.
func (p *Proxy) SetThrottle(t Throttle) error {
	if err := t.Validate(); err != nil {
		return err
	}
	p.throttleMu.Lock()
	p.throttle = t
	p.throttleMu.Unlock()
	return nil
}

func (p *Proxy) Throttle() Throttle {
	p.throttleMu.RLock()
	defer p.throttleMu.RUnlock()
	return p.throttle
}

// applyThrottle is the single hook at the end of runExchange: it covers plain
// HTTP, decrypted HTTPS, HTTP/2 and rule-synthesised responses, because all
// of them write ex.resp.Body through streamTo or resp.Write.
func (p *Proxy) applyThrottle(ex *exchange) {
	t := p.Throttle()
	if t.Latency > 0 {
		time.Sleep(t.Latency)
	}
	if ex == nil || ex.resp == nil || ex.resp.Body == nil || t.BytesPerSecond <= 0 {
		return
	}
	body := ex.resp.Body
	ex.resp.Body = &throttledBody{
		r: &throttleReader{src: body, rate: t.BytesPerSecond},
		c: body,
	}
}

type throttledBody struct {
	r io.Reader
	c io.Closer
}

func (b *throttledBody) Read(p []byte) (int, error) { return b.r.Read(p) }
func (b *throttledBody) Close() error               { return b.c.Close() }

// throttleReader delays *after* reading a chunk and before handing it to the
// downstream writer, so io.Copy's pacing is visible to the client without
// buffering the whole body. Each chunk pays for its own byte count, which
// keeps the long-run average at exactly `rate` regardless of buffer size.
type throttleReader struct {
	src  io.Reader
	rate int
	mu   sync.Mutex // one reader per exchange; guards the pacing accumulator
	next time.Time
}

func (r *throttleReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n <= 0 || r.rate <= 0 {
		return n, err
	}
	r.mu.Lock()
	now := time.Now()
	due := r.next
	if due.IsZero() || due.Before(now) {
		due = now
	}
	due = due.Add(time.Duration(float64(n) * float64(time.Second) / float64(r.rate)))
	r.next = due
	r.mu.Unlock()
	if wait := time.Until(due); wait > 0 {
		time.Sleep(wait)
	}
	return n, err
}
