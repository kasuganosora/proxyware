package panel

import (
	"os"
	"path/filepath"
	"testing"

	localcapture "proxyware/capture"
)

func replaySourceController(t *testing.T) (*Controller, *localcapture.Store, string, int) {
	t.Helper()
	c, store, dir := kernelSettingsController(t)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://source.example.com/x",
		Host: "source.example.com", Path: "/x", Status: "200",
	})
	c.refresh()
	id := c.records[0].ID
	c.LoadReplayRecord(c.records[0])
	c.rpMethod.SetValue("PUT")
	c.rpBody.SetValue("edited-body")
	return c, store, dir, id
}

// ReplaySpec.FromID becomes Record.ReplayOf in the kernel. Every kernel path
// that removes records must drop a stale source ID, while preserving the
// method/URL/body the operator has already typed into the editor.
func TestReplaySourceFollowsKernelRecordSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		act  func(t *testing.T, c *Controller, s *localcapture.Store, dir string, id int)
	}{
		{"delete", func(t *testing.T, _ *Controller, s *localcapture.Store, _ string, id int) {
			s.Delete(id)
		}},
		{"clear", func(t *testing.T, _ *Controller, s *localcapture.Store, _ string, _ int) {
			s.Clear()
		}},
		{"maxSessionsEviction", func(t *testing.T, _ *Controller, s *localcapture.Store, _ string, _ int) {
			s.SetMaxSessions(1)
			s.Add(&localcapture.Record{Method: "GET", Host: "later.example.com", Status: "200"})
		}},
		{"replaceImport", func(t *testing.T, _ *Controller, s *localcapture.Store, dir string, _ int) {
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
			c, store, dir, id := replaySourceController(t)
			if c.rpFromID != id {
				t.Fatalf("editor did not load from #%d", id)
			}
			tc.act(t, c, store, dir, id)
			c.refresh()
			spec, err := c.ReplaySpecFromEditor()
			if err != nil {
				t.Fatal(err)
			}
			if spec.FromID != 0 {
				t.Fatalf("spec still points at dead session #%d", spec.FromID)
			}
			if spec.Method != "PUT" || string(spec.Body) != "edited-body" {
				t.Fatalf("typed edits were discarded: %+v", spec)
			}
			if got := c.rpID.Value(); got != "" {
				t.Fatalf("#ID field kept the dead source: %q", got)
			}
			if got := c.rpInfo.Text(); got != "来源会话已移除 · 自定义请求" {
				t.Fatalf("editor caption stale: %q", got)
			}
		})
	}
}

// A live source keeps its provenance and the editor's input is untouched.
func TestReplaySourceSurvivesLiveRecords(t *testing.T) {
	c, store, _, id := replaySourceController(t)
	store.Add(&localcapture.Record{Method: "GET", Host: "other.example.com", Status: "200"})
	c.refresh()
	spec, err := c.ReplaySpecFromEditor()
	if err != nil {
		t.Fatal(err)
	}
	if spec.FromID != id || spec.Method != "PUT" {
		t.Fatalf("live source lost: %+v", spec)
	}
}
