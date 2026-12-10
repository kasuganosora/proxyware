package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

// -pin / -unpin are declared in main(); check the source as well as the
// runCheck wiring so headless deployments get the same pin semantics.
func TestPinFlagsAreDeclared(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, name := range []string{"pin", "unpin"} {
		if !strings.Contains(text, `flag.Int("`+name+`"`) {
			t.Errorf("missing -%s", name)
		}
	}
	for _, want := range []string{
		"Pin: *pinID, Unpin: *unpinID", "store.SetPinned(change.id, change.on)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer routes %q", want)
		}
	}
}

func TestRunCheckPinAndUnpinReachStore(t *testing.T) {
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	if code := runCheck(store, proxy, replayOptions{Pin: 2}); code != 0 {
		t.Fatalf("runCheck with -pin returned %d", code)
	}
	if store.PinnedCount() != 1 {
		t.Fatalf("pinned count = %d", store.PinnedCount())
	}
	for _, r := range store.Snapshot() {
		if r.ID == 2 && !r.Pinned {
			t.Error("pin did not land on #2")
		}
	}
	before := store.Len()
	if n := store.Clear(); n != before-1 {
		// Clear returns the number removed; 1 pinned session must remain.
		t.Errorf("unexpected clear result: removed=%d, had %d, remaining=%d",
			n, before, store.Len())
	}
	if store.Len() != 1 || !store.Snapshot()[0].Pinned {
		t.Errorf("pin did not survive Clear: %+v", store.Snapshot())
	}
	if code := runCheck(store, proxy, replayOptions{Unpin: 2}); code != 0 {
		t.Fatalf("runCheck with -unpin returned %d", code)
	}
	if store.PinnedCount() != 0 {
		t.Errorf("unpin left %d pinned sessions", store.PinnedCount())
	}
}

// -filter reads the session snapshot; -pin must be applied before that
// snapshot, otherwise "-pin 2 -filter is:pinned" reports zero hits.
func TestPinAppliesBeforeFilterInRunCheck(t *testing.T) {
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code := runCheck(store, proxy, replayOptions{Pin: 2, Filter: "is:pinned"})
	_ = w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	_ = r.Close()
	if code != 0 {
		t.Fatalf("runCheck returned %d", code)
	}
	if !strings.Contains(string(out), `筛选 "is:pinned" 命中 1 /`) {
		t.Errorf("filter did not see the pin applied in the same run:\n%s", string(out))
	}
}

func TestCLIFilterKnowsPinnedFlag(t *testing.T) {
	records := []capture.Record{
		{ID: 1, Host: "a.example.com", Pinned: true},
		{ID: 2, Host: "b.example.com"},
	}
	for _, q := range []string{"is:pinned", "flag:star"} {
		if code := printFilteredSessions(records, q); code != 0 {
			t.Errorf("CLI filter %q returned %d", q, code)
		}
	}
}
