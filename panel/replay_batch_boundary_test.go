package panel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

// Advanced Repeat is a real product surface, not just a kernel API: the three
// inputs and the batch button must be laid out, clickable, and wired through
// to Proxy.ReplayBatch with the same caps the CLI uses.
func TestReplayBatchRowIsLaidOutInsideInspector(t *testing.T) {
	c, _ := newReplayController(t)
	c.setView("replay")
	c.place(1280, 800)
	batch := []struct {
		name string
		w    widget.Widget
	}{
		{"次数", c.rpCount}, {"间隔", c.rpInterval},
		{"并发", c.rpConcurrency}, {"批量发送", c.rpBatch},
	}
	// The CSS form rectangle is the authority for the inspector's width.
	m := c.frame.metrics(1280, 800)
	right := m.formX + m.formW
	for _, ctl := range batch {
		b := c.tree.Get(ctl.w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Fatalf("%s has no viewport: %+v", ctl.name, b)
		}
		if b.X < m.formX || b.X+b.Width > right+1 {
			t.Errorf("%s escapes the inspector: %+v (form %.0f..%.0f)",
				ctl.name, b, m.formX, right)
		}
	}
	// A real 2x Metal frame showed long CJK placeholders clipped into "...".
	// The text shaper and DrawText share the same MeasureText/maxW units, so
	// this asserts the hint is actually readable in the real frame.
	for _, inp := range []*widget.Input{c.rpCount, c.rpInterval, c.rpConcurrency} {
		b := c.tree.Get(inp.ElementID()).Layout().Bounds
		maxW := b.Width - 2*c.cfg.SpaceSM
		got := float32(len([]rune(inp.Placeholder()))) * c.cfg.FontSize * 0.55
		if c.cfg.TextRenderer != nil {
			got = c.cfg.TextRenderer.MeasureText(inp.Placeholder(), c.cfg.FontSize)
		}
		if got > maxW {
			t.Errorf("placeholder %q needs %.1fpt but the field offers %.1fpt", inp.Placeholder(), got, maxW)
		}
	}
	// The batch row sits between the #ID row and the method/URL row, so it
	// must not cover either of them or the header/body editors below.
	for _, pair := range [][2]widget.Widget{
		{c.rpBatch, c.rpID}, {c.rpBatch, c.rpURL},
		{c.rpCount, c.rpHeaders}, {c.rpCount, c.rpBody},
		{c.rpBatch, c.rpSend},
	} {
		a := c.tree.Get(pair[0].ElementID()).Layout().Bounds
		b := c.tree.Get(pair[1].ElementID()).Layout().Bounds
		if a.Y < b.Y+b.Height && a.Y+a.Height > b.Y &&
			a.X < b.X+b.Width && a.X+a.Width > b.X {
			t.Errorf("batch control %+v overlaps %+v", a, b)
		}
	}
	// The body editor must keep a usable height after adding the extra row.
	if b := c.tree.Get(c.rpBody.ElementID()).Layout().Bounds; b.Height < 100 {
		t.Errorf("advanced repeat row squeezed the body editor to %.0fpt", b.Height)
	}
}

func TestReplayBatchOptionsFromEditor(t *testing.T) {
	c, _ := newReplayController(t)
	opt, err := c.ReplayBatchOptionsFromEditor()
	if err != nil {
		t.Fatal(err)
	}
	if opt.Count != 1 || opt.Concurrency != 1 || opt.Interval != 0 {
		t.Fatalf("empty row did not normalise to one attempt: %+v", opt)
	}
	c.rpCount.SetValue("4")
	c.rpInterval.SetValue("25")
	c.rpConcurrency.SetValue("2")
	opt, err = c.ReplayBatchOptionsFromEditor()
	if err != nil {
		t.Fatal(err)
	}
	if opt.Count != 4 || opt.Concurrency != 2 || opt.Interval != 25*time.Millisecond {
		t.Fatalf("parsed options = %+v", opt)
	}
	for _, tc := range []struct {
		field, value string
	}{
		{"count", "abc"}, {"count", "-1"}, {"interval", "1.5"},
		{"concurrency", "oops"}, {"count", "101"}, {"concurrency", "17"},
	} {
		c.rpCount.SetValue("2")
		c.rpInterval.SetValue("0")
		c.rpConcurrency.SetValue("1")
		switch tc.field {
		case "count":
			c.rpCount.SetValue(tc.value)
		case "interval":
			c.rpInterval.SetValue(tc.value)
		case "concurrency":
			c.rpConcurrency.SetValue(tc.value)
		}
		if _, err := c.ReplayBatchOptionsFromEditor(); err == nil {
			t.Errorf("accepted %s=%q", tc.field, tc.value)
		}
	}
	// GUI and kernel share one Normalise: concurrency above count is clamped
	// the same way on both sides, and caps above the hard limit are rejected.
	c.rpCount.SetValue("4")
	c.rpConcurrency.SetValue("5")
	guiOpt, err := c.ReplayBatchOptionsFromEditor()
	if err != nil {
		t.Fatal(err)
	}
	o := localcapture.ReplayBatchOptions{Count: 4, Concurrency: 5}
	if err := o.Normalise(); err != nil {
		t.Fatal(err)
	}
	if guiOpt.Concurrency != o.Concurrency || guiOpt.Count != o.Count {
		t.Errorf("GUI %+v and kernel %+v disagree", guiOpt, o)
	}
}

func TestReplayBatchButtonSendsEveryAttempt(t *testing.T) {
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer origin.Close()

	c, store := newReplayController(t)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://api.example.com/original",
		Host: "api.example.com", Path: "/original", Scheme: "http",
		Status: "200", Source: "proxy",
	})
	c.refresh()
	c.selected = 0
	c.LoadReplayRecord(c.records[0])
	drainMessages(c)
	c.rpURL.SetValue(origin.URL + "/batch")
	c.rpCount.SetValue("4")
	c.rpConcurrency.SetValue("2")

	// Click the actual widget, not the action method: the button wiring is
	// part of the GUI/kernel contract.
	clickButton(t, c, c.rpBatch.ElementID())
	// A replay session is added as a "..." placeholder before the request
	// completes; under -race the origin can have seen all four hits while the
	// last Complete() callback is still pending. Wait for the recorded
	// statuses instead of treating hits==4 as a finished batch.
	deadline := time.Now().Add(5 * time.Second)
	batchComplete := func() bool {
		recs := store.Snapshot()
		if len(recs) < 5 || hits.Load() != 4 {
			return false
		}
		for _, r := range recs[1:] {
			if r.Status != "200" {
				return false
			}
		}
		return true
	}
	for time.Now().Before(deadline) && !batchComplete() {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() != 4 || store.Len() != 5 {
		t.Fatalf("batch hits=%d sessions=%d", hits.Load(), store.Len())
	}
	recs := store.Snapshot()
	for _, r := range recs[1:] {
		if r.Source != "replay" || r.ReplayOf != 1 || r.Status != "200" {
			t.Fatalf("batch session #%d = %+v", r.ID, r)
		}
	}
	if msg := lastMessage(c); !strings.Contains(msg, "4 条") {
		t.Errorf("batch result was not reported: %q", msg)
	}
}

func TestReplayBatchButtonRejectsBadOptionsBeforeSending(t *testing.T) {
	c, store := newReplayController(t)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://api.example.com/original",
		Host: "api.example.com", Path: "/original", Scheme: "http",
		Status: "200", Source: "proxy",
	})
	c.refresh()
	c.selected = 0
	c.LoadReplayRecord(c.records[0])
	drainMessages(c)
	c.rpCount.SetValue("101")
	clickButton(t, c, c.rpBatch.ElementID())
	if store.Len() != 1 {
		t.Errorf("out-of-range count created sessions: %d", store.Len())
	}
	if msg := lastMessage(c); !strings.Contains(msg, "批量参数有误") {
		t.Errorf("cap violation was not reported: %q", msg)
	}
}
