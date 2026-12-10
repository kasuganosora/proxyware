package capture

import (
	"path/filepath"
	"testing"
)

func TestRuleSetSaveCreatesParentDir(t *testing.T) {
	s := NewRuleSet()
	path := filepath.Join(t.TempDir(), "nested", "rules.json")
	if err := s.SetPath(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Upsert(Rule{Name: "x", Kind: RuleBlock, Enabled: true}); err != nil {
		t.Fatalf("save failed for nested path: %v", err)
	}
}
