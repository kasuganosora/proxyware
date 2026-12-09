package capture

import (
	"path/filepath"
	"testing"
)

// Loading a persisted list must advance the ID allocator. Upsert assigns
// bp-N from nextID and replaces any rule with that ID, so a fresh manager
// that still starts at 1 would overwrite the first loaded breakpoint.
func TestBreakpointIDsSurviveReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "breakpoints.json")
	first := NewBreakpointManager()
	if err := first.SetPath(path); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := first.Upsert(BreakpointRule{
			Name: "seed", Enabled: true, Phase: BreakRequest,
		}); err != nil {
			t.Fatal(err)
		}
	}
	reloaded := NewBreakpointManager()
	if err := reloaded.SetPath(path); err != nil {
		t.Fatal(err)
	}
	added, err := reloaded.Upsert(BreakpointRule{
		Name: "new", Enabled: true, Phase: BreakResponse,
	})
	if err != nil {
		t.Fatal(err)
	}
	if added.ID != "bp-4" {
		t.Errorf("new rule got ID %q, want bp-4", added.ID)
	}
	rules := reloaded.List()
	if len(rules) != 4 {
		t.Fatalf("rules = %+v, want 4", rules)
	}
	seen := map[string]bool{}
	for i, r := range rules {
		if seen[r.ID] {
			t.Errorf("duplicate ID %q", r.ID)
		}
		seen[r.ID] = true
		if i < 3 && r.Name != "seed" {
			t.Errorf("loaded rule %d was overwritten: %+v", i, r)
		}
	}
	// A second reload must still append after the highest stored ID.
	again := NewBreakpointManager()
	if err := again.SetPath(path); err != nil {
		t.Fatal(err)
	}
	next, err := again.Upsert(BreakpointRule{Name: "another", Enabled: true, Phase: BreakBoth})
	if err != nil {
		t.Fatal(err)
	}
	if next.ID != "bp-5" || len(again.List()) != 5 {
		t.Errorf("second reload: new ID %q, %d rules", next.ID, len(again.List()))
	}
}

// IDs written by older versions or by hand need not follow bp-N; loading
// them must not break the allocator or reject the file.
func TestBreakpointLoadAcceptsExternalIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "breakpoints.json")
	seed := NewBreakpointManager()
	if err := seed.SetPath(path); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Upsert(BreakpointRule{
		ID: "custom-id", Name: "handwritten", Enabled: true, Phase: BreakRequest,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Upsert(BreakpointRule{
		ID: "bp-7", Name: "seven", Enabled: true, Phase: BreakRequest,
	}); err != nil {
		t.Fatal(err)
	}
	reloaded := NewBreakpointManager()
	if err := reloaded.SetPath(path); err != nil {
		t.Fatal(err)
	}
	added, err := reloaded.Upsert(BreakpointRule{Name: "next", Enabled: true, Phase: BreakRequest})
	if err != nil {
		t.Fatal(err)
	}
	if added.ID != "bp-8" {
		t.Errorf("new rule got ID %q, want bp-8 after bp-7", added.ID)
	}
	if len(reloaded.List()) != 3 {
		t.Errorf("rules = %+v, want 3", reloaded.List())
	}
}
