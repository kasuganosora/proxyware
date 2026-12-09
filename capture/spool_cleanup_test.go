package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func spoolFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, filepath.Join(dir, e.Name()))
	}
	return out
}

// Eviction must not leave orphaned full-body files behind: with a session cap,
// only the retained sessions' spool files may remain on disk.
func TestSpoolFilesSurviveOnlyForRetainedSessions(t *testing.T) {
	p, store := newLoopbackProxy(t)
	dir := t.TempDir()
	if err := p.SetSpoolDir(dir); err != nil {
		t.Fatal(err)
	}
	store.SetMaxSessions(2)
	payload := strings.Repeat("x", MaxBodyBytes*2+137)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer origin.Close()
	client := clientThrough(t, p)
	for i := 0; i < 4; i++ {
		resp, err := client.Get(origin.URL + "/big")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	recs := store.Snapshot()
	if len(recs) != 2 {
		t.Fatalf("retained %d sessions, want 2", len(recs))
	}
	files := spoolFiles(t, dir)
	if len(files) != len(recs) {
		t.Fatalf("spool dir has %d files, want %d: %v", len(files), len(recs), files)
	}
	want := map[string]bool{}
	for _, r := range recs {
		if r.BodyPath == "" {
			t.Fatal("retained session lost its BodyPath")
		}
		want[r.BodyPath] = true
		if _, err := os.Stat(r.BodyPath); err != nil {
			t.Errorf("retained body file missing: %v", err)
		}
	}
	for _, f := range files {
		if !want[f] {
			t.Errorf("orphaned spool file survived eviction: %s", f)
		}
	}
}

// Deleting, filter-deleting and clearing sessions all evict records. Each
// path has to clean up the same way.
func TestSpoolFilesRemovedOnDeleteAndClear(t *testing.T) {
	for _, tc := range []struct {
		name        string
		wantRemoved int
		act         func(*Store, int) int
	}{
		{"Delete", 1, func(s *Store, a int) int { return s.Delete(a) }},
		{"DeleteMatching", 2, func(s *Store, _ int) int { return s.DeleteMatching(Filter{}) }},
		{"SetMaxSessions", 1, func(s *Store, _ int) int { s.SetMaxSessions(1); return 1 }},
		{"Clear", 2, func(s *Store, _ int) int { s.Clear(); return 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := NewStore()
			s.SetSpoolDir(dir)
			var paths []string
			for i := 0; i < 2; i++ {
				f, err := os.CreateTemp(dir, "proxyware-body-*.bin")
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.WriteString("body")
				_ = f.Close()
				paths = append(paths, f.Name())
				s.Add(&Record{Method: "GET", Status: "200", BodyPath: f.Name()})
			}
			if got := tc.act(s, 1); got != tc.wantRemoved {
				t.Fatalf("removed %d records, want %d", got, tc.wantRemoved)
			}
			if got := len(s.Snapshot()); got != 2-tc.wantRemoved {
				t.Fatalf("retained %d sessions, want %d", got, 2-tc.wantRemoved)
			}
			if got := len(spoolFiles(t, dir)); got != len(s.Snapshot()) {
				t.Errorf("spool files = %d, retained sessions = %d", got, len(s.Snapshot()))
			}
			for _, r := range s.Snapshot() {
				for _, p := range paths {
					if r.BodyPath == p {
						if _, err := os.Stat(p); err != nil {
							t.Errorf("retained session's body file was deleted: %v", err)
						}
					}
				}
			}
		})
	}
}

// Imported sessions carry arbitrary BodyPath values. Cleanup must never
// delete a file outside the proxy's own spool directory, nor a foreign file
// that happens to sit next to our temp files.
func TestSpoolCleanupNeverDeletesForeignBodyPaths(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "proxyware-body-external.bin")
	if err := os.WriteFile(outside, []byte("external"), 0600); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(dir, "not-ours.bin")
	if err := os.WriteFile(foreign, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.SetSpoolDir(dir)
	s.Add(&Record{Method: "GET", Status: "200", BodyPath: outside})
	s.Add(&Record{Method: "GET", Status: "200", BodyPath: foreign})
	s.Clear()
	for _, p := range []string{outside, foreign} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("foreign body file was deleted: %s (%v)", p, err)
		}
	}
	if got := len(spoolFiles(t, dir)); got != 1 {
		t.Errorf("spool dir has %d files, want the one foreign file", got)
	}
}

// Without a configured spool directory, cleanup must be a no-op even for a
// path that looks like one of ours.
func TestSpoolCleanupIsInertWithoutSpoolDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxyware-body-x.bin")
	if err := os.WriteFile(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.Add(&Record{Method: "GET", Status: "200", BodyPath: path})
	s.Clear()
	if _, err := os.Stat(path); err != nil {
		t.Errorf("file was deleted without a configured spool dir: %v", err)
	}
}
