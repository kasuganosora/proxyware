package capture

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// The GUI edits rules, breakpoints and MITM lists while proxy goroutines are
// capturing traffic. This exercises those paths concurrently under -race and
// asserts that no request is lost or mis-recorded.
func TestConcurrentCaptureWhileConfigurationChanges(t *testing.T) {
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	defer origin.Close()
	if err := p.Rules.SetPath(t.TempDir() + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Rules.Upsert(Rule{
		Name: "toggle", Enabled: true, Kind: RuleRewrite,
		Match:      RuleMatch{Path: "/never-matches"},
		SetHeaders: map[string]string{"X-Stress": "1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "idle", Enabled: false, Phase: BreakRequest, Path: "/never-matches",
	}); err != nil {
		t.Fatal(err)
	}
	client := clientThrough(t, p)
	client.Timeout = 5 * time.Second

	const workers, each = 12, 6
	var wg sync.WaitGroup
	errs := make(chan error, workers*each+1)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				resp, err := client.Get(fmt.Sprintf("%s/stress/%d/%d", origin.URL, w, i))
				if err != nil {
					errs <- err
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errs <- fmt.Errorf("worker %d got %d", w, resp.StatusCode)
				}
				_ = store.Snapshot()
			}
		}(w)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, _ = p.Rules.SetEnabled("toggle", i%2 == 0)
			_, _ = p.Breakpoints.Upsert(BreakpointRule{
				ID: "idle", Name: "idle", Enabled: i%3 == 0,
				Phase: BreakRequest, Path: "/never-matches",
			})
			p.SetMITMHosts([]string{"a.example"}, []string{"b.example"})
			_ = store.Snapshot()
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent request failed: %v", err)
	}
	if got := len(store.Snapshot()); got != workers*each {
		t.Errorf("captured %d sessions, want %d", got, workers*each)
	}
}
