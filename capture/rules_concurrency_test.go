package capture

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Upsert, Remove and SetEnabled share one persisted file. After all writers
// finish, a fresh RuleSet loaded from that file must describe exactly the same
// list as the live one; an older snapshot overwriting a newer write would
// resurrect deleted rules on the next restart.
func TestRuleSetConcurrentEditsKeepFileInSync(t *testing.T) {
	for round := 0; round < 5; round++ {
		path := filepath.Join(t.TempDir(), "rules.json")
		s := NewRuleSet()
		if err := s.SetPath(path); err != nil {
			t.Fatal(err)
		}
		// A sizeable snapshot makes json.MarshalIndent inside Save() long
		// enough for a concurrent saveLocked() to interleave with it.
		bulk := makeString(256)
		for i := 0; i < 30; i++ {
			if _, err := s.Upsert(Rule{Name: fmt.Sprintf("seed-%d", i), Enabled: true,
				Kind: RuleBlock, Body: bulk}); err != nil {
				t.Fatal(err)
			}
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				<-start
				for k := 0; k < 8; k++ {
					if _, err := s.Upsert(Rule{
						Name: fmt.Sprintf("w%d-%d", w, k), Enabled: true, Kind: RuleBlock,
					}); err != nil {
						t.Errorf("upsert: %v", err)
					}
				}
			}(w)
		}
		for d := 0; d < 4; d++ {
			wg.Add(1)
			go func(d int) {
				defer wg.Done()
				<-start
				for k := 0; k < 8; k++ {
					_, _ = s.Remove(fmt.Sprintf("rule-%d", 1+d*2+k%2))
					_, _ = s.SetEnabled(fmt.Sprintf("rule-%d", 9+d), false)
				}
			}(d)
		}
		close(start)
		wg.Wait()

		reloaded := NewRuleSet()
		if err := reloaded.SetPath(path); err != nil {
			t.Fatalf("round %d reload: %v", round, err)
		}
		live, _ := json.Marshal(s.List())
		onDisk, _ := json.Marshal(reloaded.List())
		if string(live) != string(onDisk) {
			t.Fatalf("round %d: persisted rules diverged from memory\nlive=%s\ndisk=%s", round, live, onDisk)
		}
	}
}

func makeString(n int) string { return strings.Repeat("r", n) }
