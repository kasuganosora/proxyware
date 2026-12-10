package capture

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func batchOrigin(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(origin.Close)
	return origin.URL, &hits
}

func TestReplayBatchSendsEveryAttempt(t *testing.T) {
	url, hits := batchOrigin(t)
	p, store := newLoopbackProxy(t)
	spec := ReplaySpec{Method: "GET", URL: url + "/batch", FromID: 42}
	ids, err := p.ReplayBatch(spec, ReplayBatchOptions{Count: 4, Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 4 || hits.Load() != 4 {
		t.Fatalf("sequential batch ids=%v hits=%d", ids, hits.Load())
	}
	for _, id := range ids {
		r, ok := store.Get(id)
		if !ok || r.Source != "replay" || r.ReplayOf != 42 || r.Status != "200" {
			t.Fatalf("batch session #%d = %+v ok=%v", id, r, ok)
		}
	}
	before := store.Len()
	ids, err = p.ReplayBatch(spec, ReplayBatchOptions{Count: 6, Concurrency: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 6 || store.Len() != before+6 || hits.Load() != 10 {
		t.Fatalf("concurrent batch ids=%v sessions=%d hits=%d", ids, store.Len(), hits.Load())
	}
}

func TestReplayBatchIntervalIsHonoured(t *testing.T) {
	url, _ := batchOrigin(t)
	p, _ := newLoopbackProxy(t)
	spec := ReplaySpec{Method: "GET", URL: url + "/paced"}
	start := time.Now()
	if _, err := p.ReplayBatch(spec, ReplayBatchOptions{Count: 3, Interval: 15 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
		t.Fatalf("interval was skipped: elapsed %v", elapsed)
	}
}

func TestReplayBatchPacesConcurrentLaunches(t *testing.T) {
	var mu sync.Mutex
	var arrivals []time.Time
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(origin.Close)
	p, store := newLoopbackProxy(t)
	spec := ReplaySpec{Method: "GET", URL: origin.URL + "/paced-concurrent"}
	_, err := p.ReplayBatch(spec, ReplayBatchOptions{
		Count: 4, Concurrency: 2, Interval: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(arrivals) != 4 {
		t.Fatalf("origin saw %d attempts", len(arrivals))
	}
	sort.Slice(arrivals, func(i, j int) bool { return arrivals[i].Before(arrivals[j]) })
	// Four launches have three gaps. Sleeping inside each goroutine instead
	// of pacing the launcher collapses the arrivals into two bursts of two,
	// leaving a single large gap. Allow scheduling jitter on the first
	// arrival; the real defect shifts the whole shape, not one gap.
	spaced := 0
	for i := 1; i < len(arrivals); i++ {
		if arrivals[i].Sub(arrivals[i-1]) >= 12*time.Millisecond {
			spaced++
		}
	}
	if spaced < 2 {
		t.Fatalf("only %d/3 launches were spaced by the interval: %v", spaced, arrivals)
	}
	if store.Len() != 4 {
		t.Errorf("paced batch produced %d sessions", store.Len())
	}
}

func TestReplayBatchValidation(t *testing.T) {
	url, _ := batchOrigin(t)
	p, _ := newLoopbackProxy(t)
	spec := ReplaySpec{Method: "GET", URL: url + "/x"}
	if _, err := p.ReplayBatch(spec, ReplayBatchOptions{Count: maxReplayCount + 1}); err == nil {
		t.Error("count above the cap was accepted")
	}
	if _, err := p.ReplayBatch(spec, ReplayBatchOptions{Count: 2, Concurrency: maxReplayConcurrency + 1}); err == nil {
		t.Error("concurrency above the cap was accepted")
	}
	if _, err := p.ReplayBatch(ReplaySpec{}, ReplayBatchOptions{Count: 1}); err == nil {
		t.Error("invalid spec was accepted")
	}
	// Zero/negative options normalise to one attempt, not a silent no-op.
	ids, err := p.ReplayBatch(spec, ReplayBatchOptions{Interval: -time.Second})
	if err != nil || len(ids) != 1 {
		t.Fatalf("normalised batch = %v, %v", ids, err)
	}
}

func TestReplayBatchReportsFailedAttempts(t *testing.T) {
	p, store := newLoopbackProxy(t)
	// A port with no listener: every attempt becomes an ERR session.
	spec := ReplaySpec{Method: "GET", URL: "http://127.0.0.1:1/unreachable"}
	ids, err := p.ReplayBatch(spec, ReplayBatchOptions{Count: 2})
	if err == nil {
		t.Fatal("upstream failure was swallowed")
	}
	if len(ids) != 2 {
		t.Fatalf("failed attempts produced %d ids", len(ids))
	}
	for _, id := range ids {
		r, ok := store.Get(id)
		if !ok || r.Status != "ERR" {
			t.Fatalf("failed attempt #%d was not recorded: %+v", id, r)
		}
	}
}
