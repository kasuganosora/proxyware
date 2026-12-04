package panel

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

func drainMessages(c *Controller) {
	for {
		select {
		case <-c.messages:
		default:
			return
		}
	}
}

func lastMessage(c *Controller) string {
	var last string
	for {
		select {
		case msg := <-c.messages:
			last = msg
		default:
			return last
		}
	}
}

func newReplayController(t *testing.T) (*Controller, *localcapture.Store) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)
	return c, store
}

func TestParseReplayHeaders(t *testing.T) {
	hs, err := parseReplayHeaders("# pasted from a capture\nContent-Type: application/json\n\nX-Specified: yes\r\nX-Empty:\n")
	if err != nil {
		t.Fatalf("parseReplayHeaders: %v", err)
	}
	want := []localcapture.Header{
		{Key: "Content-Type", Value: "application/json"},
		{Key: "X-Specified", Value: "yes"},
		{Key: "X-Empty", Value: ""},
	}
	if len(hs) != len(want) {
		t.Fatalf("parsed %d headers, want %d: %+v", len(hs), len(want), hs)
	}
	for i := range want {
		if hs[i] != want[i] {
			t.Errorf("header %d = %+v, want %+v", i, hs[i], want[i])
		}
	}
	if _, err := parseReplayHeaders("Content-Type: ok\nthis-line-has-no-colon"); err == nil {
		t.Fatal("a malformed header line was accepted")
	}
	if got := formatReplayHeaders(want); !strings.Contains(got, "X-Specified: yes") {
		t.Errorf("formatReplayHeaders lost a header: %q", got)
	}
}

func TestReplayEditorLoadsSpecifiedRequestByID(t *testing.T) {
	c, store := newReplayController(t)
	for _, path := range []string{"/one", "/two", "/three"} {
		store.Add(&localcapture.Record{
			Method: "POST", URL: "http://api.example.com" + path,
			Host: "api.example.com", Path: path, Scheme: "http", Status: "200",
			Source: "proxy", ReqRaw: []byte("body-" + path),
			ReqHeaders: []localcapture.Header{{Key: "X-Origin", Value: path}},
		})
	}
	c.refresh()
	// Deliberately leave the selection empty: an #ID must be enough on its own.
	c.selected = -1

	c.rpID.SetValue("#2")
	c.LoadReplayFromInput()
	if c.rpFromID != 2 {
		t.Fatalf("rpFromID = %d, want 2", c.rpFromID)
	}
	if c.rpURL.Value() != "http://api.example.com/two" {
		t.Errorf("URL = %q, want the /two request", c.rpURL.Value())
	}
	if c.rpMethod.Value() != "POST" || c.rpBody.Value() != "body-/two" {
		t.Errorf("method/body = %q / %q", c.rpMethod.Value(), c.rpBody.Value())
	}
	if !strings.Contains(c.rpHeaders.Value(), "X-Origin: /two") {
		t.Errorf("headers = %q", c.rpHeaders.Value())
	}
	spec, err := c.ReplaySpecFromEditor()
	if err != nil {
		t.Fatalf("loaded editor does not validate: %v", err)
	}
	if spec.FromID != 2 || spec.Method != "POST" {
		t.Errorf("spec = %+v", spec)
	}

	drainMessages(c)
	c.rpID.SetValue("999")
	c.LoadReplayFromInput()
	if c.rpFromID != 2 {
		t.Error("a missing ID overwrote the loaded request")
	}
	if msg := lastMessage(c); !strings.Contains(msg, "找不到会话 #999") {
		t.Errorf("unexpected message: %q", msg)
	}
}

func TestReplayEditorRejectsTunnelAndBadID(t *testing.T) {
	c, store := newReplayController(t)
	store.Add(&localcapture.Record{
		Method: "CONNECT", Host: "secure.example.com:443", Tunnel: true,
		Status: "TUNNEL", Source: "proxy",
	})
	c.refresh()
	c.rpID.SetValue("1")
	c.LoadReplayFromInput()
	if strings.TrimSpace(c.rpURL.Value()) != "" {
		t.Errorf("a CONNECT tunnel should not fill the editor: %q", c.rpURL.Value())
	}
	select {
	case msg := <-c.messages:
		if !strings.Contains(msg, "无法回放") {
			t.Errorf("unexpected message: %q", msg)
		}
	default:
		t.Error("tunnel load did not report an error")
	}

	c.rpID.SetValue("abc")
	c.LoadReplayFromInput()
	select {
	case msg := <-c.messages:
		if !strings.Contains(msg, "正整数") {
			t.Errorf("unexpected message: %q", msg)
		}
	default:
		t.Error("non-numeric ID did not report an error")
	}
}

func TestReplayEditorSendsSpecifiedRequest(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte(strings.Join([]string{
			r.Method, r.URL.RequestURI(), r.Header.Get("X-Specified"), string(body),
		}, "|")))
	}))
	defer origin.Close()

	c, store := newReplayController(t)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://api.example.com/original",
		Host: "api.example.com", Path: "/original", Scheme: "http",
		Status: "200", Source: "proxy", ReqRaw: []byte("original-body"),
	})
	c.refresh()
	c.selected = 0
	c.rpID.SetValue("1")
	c.LoadReplayFromInput()

	// Specify every part of the request, not just the body.
	c.rpMethod.SetValue("PATCH")
	c.rpURL.SetValue(origin.URL + "/specified?from=1")
	c.rpHeaders.SetValue("X-Specified: edited\n# comment\nContent-Type: text/plain")
	c.rpBody.SetValue("edited-body")
	c.RunReplayCustom()

	deadline := time.Now().Add(5 * time.Second)
	var last localcapture.Record
	for time.Now().Before(deadline) {
		if recs := store.Snapshot(); len(recs) >= 2 {
			last = recs[len(recs)-1]
			if last.Status != "..." {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if last.Status != "200" {
		t.Fatalf("specified replay did not complete: status=%q err=%q", last.Status, last.Err)
	}
	if last.ReplayOf != 1 || last.Source != "replay" {
		t.Errorf("provenance = %d / %q, want 1 / replay", last.ReplayOf, last.Source)
	}
	for _, want := range []string{"PATCH", "/specified?from=1", "edited", "edited-body"} {
		if !strings.Contains(last.RespBody, want) {
			t.Errorf("origin did not see %q: %q", want, last.RespBody)
		}
	}
	if strings.Contains(last.RespBody, "/original") || strings.Contains(last.RespBody, "original-body") {
		t.Errorf("replay still used the captured request: %q", last.RespBody)
	}
}

func TestReplayEditorPreservesBinaryBodyBytes(t *testing.T) {
	c, store := newReplayController(t)
	raw := []byte{0x00, 0x1b, 'A', 0xff, '\n', 0x7f, 'Z'}
	store.Add(&localcapture.Record{
		Method: "POST", URL: "http://api.example.com/binary",
		Host: "api.example.com", Path: "/binary", Scheme: "http",
		Status: "200", Source: "proxy", ReqRaw: raw,
	})
	c.refresh()
	c.selected = 0
	c.LoadReplayRecord(c.records[0])
	spec, err := c.ReplaySpecFromEditor()
	if err != nil {
		t.Fatalf("binary body made the editor invalid: %v", err)
	}
	if string(spec.Body) != string(raw) {
		t.Errorf("body changed on load: % X, want % X", spec.Body, raw)
	}
	if string(c.rpBody.Value()) != string(raw) {
		t.Errorf("TextArea did not keep the raw bytes: % X", []byte(c.rpBody.Value()))
	}
}

func TestReplayEditorRejectsInvalidSpecBeforeSending(t *testing.T) {
	c, store := newReplayController(t)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://api.example.com/ok",
		Host: "api.example.com", Path: "/ok", Scheme: "http", Status: "200",
	})
	c.refresh()
	c.selected = 0
	c.LoadReplayRecord(c.records[0])
	drainMessages(c)
	c.rpURL.SetValue("/relative-only")
	c.RunReplayCustom()
	if store.Len() != 1 {
		t.Errorf("invalid spec created a session: %d", store.Len())
	}
	if msg := lastMessage(c); !strings.Contains(msg, "回放参数有误") {
		t.Errorf("unexpected message: %q", msg)
	}
}

func TestReplayViewLayoutShowsAndHidesEditor(t *testing.T) {
	c, _ := newReplayController(t)
	c.place(1280, 800)
	for _, w := range c.replayWidgets {
		b := c.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width > 0 || b.Height > 0 {
			t.Errorf("replay widget visible before switching to replay view: %+v", b)
		}
	}

	c.setView("replay")
	c.place(1280, 800)
	for _, w := range c.replayWidgets {
		b := c.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("replay widget has no viewport: %+v", b)
		}
	}
	for _, w := range []widget.Widget{c.textView, c.hexView} {
		b := c.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width > 0 || b.Height > 0 {
			t.Errorf("captured inspector still visible in replay view: %+v", b)
		}
	}

	c.setView("text")
	c.place(1280, 800)
	for _, w := range c.replayWidgets {
		b := c.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width > 0 || b.Height > 0 {
			t.Errorf("replay widget not hidden after leaving replay view: %+v", b)
		}
	}
	if c.tree.Get(c.textView.ElementID()).Layout().Bounds.Width <= 0 {
		t.Error("text inspector did not come back")
	}
}

// TestWindowReplayFrame captures a real Metal frame of the specified-replay
// editor, so the form is verified as pixels rather than only as bounds.
// A real Metal frame showed this message clipped in the toast and ending in
// an ellipsis in the status line (both truncate around 16 glyphs). Keep the
// sentence short enough to be read in full in both places.
func TestLoadReplayMessageFitsToastAndStatus(t *testing.T) {
	c, store := newReplayController(t)
	addSampleSession(store, "GET", "/users", "200", "api.example.com", "")
	c.refresh()
	if len(c.records) == 0 {
		t.Fatal("no sessions to load into the replay editor")
	}
	drainMessages(c)
	c.LoadReplayRecord(c.records[0])
	msg := lastMessage(c)
	if msg == "" {
		t.Fatal("LoadReplayRecord did not report anything to the user")
	}
	if n := len([]rune(msg)); n > 16 {
		t.Errorf("message is %d glyphs; toast/status truncate near 16: %q", n, msg)
	}
	if strings.Contains(msg, "…") {
		t.Errorf("message already contains a truncation marker: %q", msg)
	}
}

func TestWindowReplayFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()

	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer proxy.Stop()
	if err := proxy.SelfTest(); err != nil {
		t.Fatalf("self test: %v", err)
	}

	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.selected = 0
	c.setView("replay")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if strings.TrimSpace(c.rpURL.Value()) == "" {
		t.Fatal("replay editor was not prefilled from the selected request")
	}

	env.renderFrames(root, 3)
	img, err := imagecapture.Screenshot(env.backend)
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	const path = "/tmp/proxyware_replay.png"
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	t.Logf("replay frame saved: %s (%dx%d)", path, img.Bounds().Dx(), img.Bounds().Dy())
	if n := distinctColors(img); n < 20 {
		t.Errorf("replay frame looks blank: %d distinct colors", n)
	}
}
