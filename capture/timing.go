package capture

import (
	"crypto/tls"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

// Timing is the per-exchange phase breakdown, the same shape HAR 1.2 uses in
// its timings object. Values are milliseconds. A zero phase means "not
// measured" (DNS on a reused connection, TLS on plain HTTP, ...) rather than
// "instant"; Reused makes that explicit for the inspector.
//
// Proxyman's Timeline is the reference: DNS -> TCP -> TLS -> 发送 -> 等待
// (TTFB) -> 接收. Everything is derived from real net/http/httptrace events
// on the upstream RoundTrip, never estimated from wall-clock guesses.
type Timing struct {
	DNS     float64 `json:"dns,omitempty"`
	Connect float64 `json:"connect,omitempty"`
	TLS     float64 `json:"ssl,omitempty"`
	Send    float64 `json:"send,omitempty"`
	Wait    float64 `json:"wait,omitempty"`
	Receive float64 `json:"receive,omitempty"`
	Reused  bool    `json:"reused,omitempty"`
}

// TTFB is the time until the first upstream response byte.
func (t Timing) TTFB() float64 { return t.DNS + t.Connect + t.TLS + t.Send + t.Wait }

// Total is the sum of all observed phases.
func (t Timing) Total() float64 { return t.TTFB() + t.Receive }

// Measured reports whether any httptrace event fired for this exchange.
func (t Timing) Measured() bool {
	return t.DNS > 0 || t.Connect > 0 || t.TLS > 0 ||
		t.Send > 0 || t.Wait > 0 || t.Receive > 0 || t.Reused
}

// timingCollector owns the mutable trace state. httptrace callbacks run on the
// transport's goroutines, while Store.Complete reads the snapshot on the
// exchange goroutine, so every field is mutex-protected.
type timingCollector struct {
	mu           sync.Mutex
	start        time.Time
	dnsStart     time.Time
	connectStart time.Time
	tlsStart     time.Time
	wroteRequest time.Time
	firstByte    time.Time
	t            Timing
}

func (c *timingCollector) set(fn func(*Timing)) {
	c.mu.Lock()
	fn(&c.t)
	c.mu.Unlock()
}

// newTimingCollector returns the trace to attach to the outbound request and
// the collector whose snapshot() is stored on the Record when it completes.
func newTimingCollector(start time.Time) (*timingCollector, *httptrace.ClientTrace) {
	c := &timingCollector{start: start}
	mark := func(dst *time.Time) {
		c.mu.Lock()
		*dst = time.Now()
		c.mu.Unlock()
	}
	elapsed := func(from *time.Time) float64 {
		c.mu.Lock()
		defer c.mu.Unlock()
		if from.IsZero() {
			return 0
		}
		return float64(time.Since(*from).Microseconds()) / 1000
	}
	return c, &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { mark(&c.dnsStart) },
		DNSDone: func(httptrace.DNSDoneInfo) {
			ms := elapsed(&c.dnsStart)
			c.set(func(t *Timing) { t.DNS += ms })
		},
		ConnectStart: func(string, string) { mark(&c.connectStart) },
		ConnectDone: func(string, string, error) {
			ms := elapsed(&c.connectStart)
			c.set(func(t *Timing) { t.Connect += ms })
		},
		TLSHandshakeStart: func() { mark(&c.tlsStart) },
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			ms := elapsed(&c.tlsStart)
			c.set(func(t *Timing) { t.TLS += ms })
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				c.set(func(t *Timing) { t.Reused = true })
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err != nil {
				return
			}
			c.mu.Lock()
			c.wroteRequest = time.Now()
			// Connection setup is part of the elapsed time but has its own
			// HAR phases, so it must not be counted twice.
			elapsedMS := float64(c.wroteRequest.Sub(c.start).Microseconds()) / 1000
			c.t.Send = elapsedMS - (c.t.DNS + c.t.Connect + c.t.TLS)
			if c.t.Send < 0 {
				c.t.Send = 0
			}
			c.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			c.mu.Lock()
			c.firstByte = time.Now()
			if !c.wroteRequest.IsZero() {
				c.t.Wait = float64(c.firstByte.Sub(c.wroteRequest).Microseconds()) / 1000
			}
			c.mu.Unlock()
		},
	}
}

// snapshot closes the last phase using the exchange's total duration and
// returns a detached value. It is safe to call more than once.
func (c *timingCollector) snapshot(total time.Duration) *Timing {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.t
	if !c.firstByte.IsZero() {
		t.Receive = float64(total.Microseconds())/1000 - t.TTFB()
		if t.Receive < 0 {
			t.Receive = 0
		}
	}
	if !t.Measured() {
		return nil
	}
	return &t
}

// withTiming attaches a phase collector to an outbound request. The returned
// collector must be passed to the exchange's finish path.
func withTiming(req *http.Request, start time.Time) (*http.Request, *timingCollector) {
	collector, trace := newTimingCollector(start)
	return req.WithContext(httptrace.WithClientTrace(req.Context(), trace)), collector
}
