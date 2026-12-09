package panel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The diff view pins record IDs in GUI state. Every kernel path that removes
// or replaces records must clear those pins, otherwise the view shows an empty
// side with a dead #ID in its header instead of the "pick a side" hint.
func TestDiffPinsFollowKernelRecordSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		act  func(t *testing.T, c *Controller, s *localcapture.Store, dir string)
	}{
		{"delete", func(t *testing.T, c *Controller, s *localcapture.Store, _ string) {
			s.Delete(c.records[0].ID)
		}},
		{"clear", func(t *testing.T, c *Controller, s *localcapture.Store, _ string) {
			s.Clear()
		}},
		{"maxSessionsEviction", func(t *testing.T, c *Controller, s *localcapture.Store, _ string) {
			s.SetMaxSessions(1)
			s.Add(&localcapture.Record{Method: "GET", Host: "later.example.com", Status: "200"})
		}},
		{"replaceImport", func(t *testing.T, c *Controller, s *localcapture.Store, dir string) {
			path := filepath.Join(dir, "replace.json")
			if err := os.WriteFile(path, []byte(`[{"id":99,"method":"GET","host":"restored.example.com","status":"200"}]`), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Restore(path); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, store, dir := kernelSettingsController(t)
			store.Add(&localcapture.Record{Method: "GET", Host: "pinned.example.com", Status: "200"})
			c.refresh()
			c.setView("diff")
			id := c.records[0].ID
			c.ex.diffLeft, c.ex.diffRight = id, id
			c.refreshExtras()
			if !strings.Contains(c.ex.diff.LeftText(), "HTTP/1.1 200") {
				t.Fatalf("pin did not render: %q", c.ex.diff.LeftText())
			}
			tc.act(t, c, store, dir)
			c.refresh()
			if c.ex.diffLeft != 0 || c.ex.diffRight != 0 {
				t.Fatalf("stale pins: A=#%d B=#%d", c.ex.diffLeft, c.ex.diffRight)
			}
			if !strings.Contains(c.ex.diff.LeftText(), "设为对比 A") ||
				!strings.Contains(c.ex.diff.RightText(), "设为对比 B") {
				t.Fatalf("diff view did not fall back to hints: %q / %q",
					c.ex.diff.LeftText(), c.ex.diff.RightText())
			}
			if !strings.Contains(c.metaText.Text(), "A=#0") {
				t.Fatalf("inspector header kept the dead ID: %q", c.metaText.Text())
			}
		})
	}
}

// A pin to a session that is still alive must survive unrelated refreshes.
func TestDiffPinsSurviveLiveRecords(t *testing.T) {
	c, store, _ := kernelSettingsController(t)
	store.Add(&localcapture.Record{Method: "GET", Host: "a.example.com", Status: "200"})
	c.refresh()
	c.setView("diff")
	id := c.records[0].ID
	c.ex.diffLeft = id
	c.refreshExtras()
	store.Add(&localcapture.Record{Method: "GET", Host: "b.example.com", Status: "200"})
	c.refresh()
	if c.ex.diffLeft != id {
		t.Fatalf("live pin was dropped: A=#%d want #%d", c.ex.diffLeft, id)
	}
	if !strings.Contains(c.ex.diff.LeftText(), "HTTP/1.1 200") {
		t.Fatalf("live pin lost its text: %q", c.ex.diff.LeftText())
	}
}
