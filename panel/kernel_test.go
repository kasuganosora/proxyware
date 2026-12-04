package panel

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/widget"
	localcapture "proxyware/capture"
)

func newKernelController(t *testing.T) *Controller {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)
	return c
}

// startPausedExchange drives the real Intercept/Resolve path so GUI tests never
// rely on a hand-built PendingBreak that the kernel could never produce.
func startPausedExchange(t *testing.T, c *Controller, body string) (localcapture.PendingBreak, <-chan localcapture.BreakEdit) {
	t.Helper()
	if _, err := c.proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "pause-all", Enabled: true, Phase: localcapture.BreakRequest,
	}); err != nil {
		t.Fatalf("upsert breakpoint: %v", err)
	}
	req, _ := http.NewRequest("POST", "http://example.com/api", strings.NewReader(body))
	req.Header.Set("X-Test", "1")
	ch := make(chan localcapture.BreakEdit, 1)
	go func() {
		edit, _, _ := c.proxy.Breakpoints.Intercept("request", 7, req, nil, []byte(body))
		ch <- edit
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pending := c.proxy.Breakpoints.PendingList(); len(pending) > 0 {
			return pending[0], ch
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no pending break was registered")
	return localcapture.PendingBreak{}, ch
}

func TestBreakDocumentRoundTrip(t *testing.T) {
	p := localcapture.PendingBreak{
		Phase: "response", Method: "PUT",
		URL: "https://example.com/v1/item?a=1:2", Status: 201,
		Reason: "Created",
		Headers: []localcapture.Header{
			{Key: "Content-Type", Value: "application/json"},
			{Key: "X-Note", Value: "colon: inside value"},
		},
		Body: "{\"ok\":true}\nsecond line",
	}
	text := formatPendingBreak(p)
	if !strings.Contains(text, "METHOD: PUT") || !strings.Contains(text, "STATUS: 201") {
		t.Fatalf("header section missing from %q", text)
	}
	got := parseBreakEdit(text)
	if got.Method != "PUT" || got.URL != p.URL || got.Status != 201 || got.Reason != "Created" {
		t.Errorf("scalar fields did not round-trip: %+v", got)
	}
	if len(got.Headers) != 2 || got.Headers[1].Value != "colon: inside value" {
		t.Errorf("headers did not round-trip: %+v", got.Headers)
	}
	if string(got.Body) != p.Body {
		t.Errorf("body did not round-trip: got %q want %q", got.Body, p.Body)
	}

	// CRLF input must produce the same parse result as LF input.
	withCRLF := strings.ReplaceAll(text, "\n", "\r\n")
	if other := parseBreakEdit(withCRLF); string(other.Body) != p.Body || other.Method != "PUT" {
		t.Errorf("CRLF document parsed differently: %+v", other)
	}
	_, body := splitBreakDocument(withCRLF)
	if body != p.Body {
		t.Errorf("splitBreakDocument lost the body: %q", body)
	}

	// A request pause has no status line; printing "STATUS: 0" there would be
	// an editable-looking field that cannot affect the outbound request.
	requestOnly := p
	requestOnly.Phase = "request"
	requestText := formatPendingBreak(requestOnly)
	if strings.Contains(requestText, "STATUS:") || strings.Contains(requestText, "REASON:") {
		t.Errorf("request pause should not show response-only fields:\n%s", requestText)
	}
	if parsed := parseBreakEdit(requestText); parsed.Method != "PUT" || string(parsed.Body) != p.Body {
		t.Errorf("request-only document parsed incorrectly: %+v", parsed)
	}
}

// A header-only edit must not replace the original streaming body with the
// editor's text preview. This was a real defect: resolveSelectedPending used
// to compare the whole document, so any header change set BodyEdited=true.
func TestBreakEditorHeaderOnlyEditKeepsBody(t *testing.T) {
	c := newKernelController(t)
	defer c.proxy.Breakpoints.Close()
	pending, edits := startPausedExchange(t, c, "original-body")

	c.ex.loadPendingEditor(pending)
	original := c.ex.pausedEditor.Value()
	edited := strings.Replace(original, "X-Test: 1", "X-Test: 2", 1)
	if edited == original {
		t.Fatalf("header line not present in editor text: %q", original)
	}
	c.ex.pausedEditor.SetValue(edited)
	c.resolveSelectedPending(localcapture.BreakContinue)

	got := <-edits
	if got.BodyEdited {
		t.Errorf("header-only edit set BodyEdited=true; the streaming body would be replaced by the preview")
	}
	if len(got.Headers) != 1 || got.Headers[0].Value != "2" {
		t.Errorf("header edit was not propagated: %+v", got.Headers)
	}
}

// The mirror case guards against an over-correction: a real body change must
// still reach the origin server.
func TestBreakEditorBodyEditReplacesBody(t *testing.T) {
	c := newKernelController(t)
	defer c.proxy.Breakpoints.Close()
	pending, edits := startPausedExchange(t, c, "original-body")

	c.ex.loadPendingEditor(pending)
	edited := strings.Replace(c.ex.pausedEditor.Value(), "original-body", "rewritten", 1)
	c.ex.pausedEditor.SetValue(edited)
	c.resolveSelectedPending(localcapture.BreakContinue)

	got := <-edits
	if !got.BodyEdited || string(got.Body) != "rewritten" {
		t.Errorf("body edit was lost: BodyEdited=%v Body=%q", got.BodyEdited, got.Body)
	}
}

func TestResolveSelectedPendingDrop(t *testing.T) {
	c := newKernelController(t)
	defer c.proxy.Breakpoints.Close()
	pending, edits := startPausedExchange(t, c, "original-body")

	c.ex.loadPendingEditor(pending)
	c.ex.pausedEditor.SetValue("operator typed something")
	c.resolveSelectedPending(localcapture.BreakDrop)

	got := <-edits
	if got.BodyEdited || got.Body != nil || got.Method != "" {
		t.Errorf("drop must carry no edits, got %+v", got)
	}
	if c.proxy.Breakpoints.PendingCount() != 0 {
		t.Error("dropped exchange is still pending")
	}
}

func TestKernelDiagnosticsRendersProtocolMetadata(t *testing.T) {
	r := &localcapture.Record{
		Proto: "h2", MITM: true, Source: "mitm",
		RuleHits: []string{"block-ads", "rewrite-host"}, Breakpoint: "pause-api",
		Note: "重点排查", Tags: []string{"slow", "retry"}, BodyPath: "/tmp/full-body.bin",
		ReqHeaders: []localcapture.Header{
			{Key: "Cookie", Value: "sid=abc; theme=dark"},
		},
		RespHeaders: []localcapture.Header{
			{Key: "Set-Cookie", Value: "token=xyz; Path=/; HttpOnly; Secure"},
		},
		Frames: []localcapture.Frame{
			{Seq: 1, Direction: "client", Opcode: 0x1, Fin: true, Length: 5, Payload: "hello"},
			{Seq: 2, Direction: "server", Opcode: 0x8, Fin: true, Length: 0, Payload: ""},
		},
	}
	request := kernelDiagnostics(r, true)
	for _, want := range []string{
		"── 协议 ──", "h2", "已解密", "mitm", "── 规则与断点 ──",
		"block-ads", "rewrite-host", "pause-api", "重点排查", "slow", "retry",
		"完整响应体已落盘", "Cookies (2)", "sid=abc", "theme=dark",
	} {
		if !strings.Contains(request, want) {
			t.Errorf("request diagnostics missing %q:\n%s", want, request)
		}
	}
	if strings.Contains(request, "WebSocket 帧") {
		t.Error("request view must not list response-side WebSocket frames")
	}

	response := kernelDiagnostics(r, false)
	for _, want := range []string{
		"Cookies (1)", "token=xyz", "HttpOnly", "Secure",
		"WebSocket 帧 (2)", "TEXT", "CLOSE", "hello",
	} {
		if !strings.Contains(response, want) {
			t.Errorf("response diagnostics missing %q:\n%s", want, response)
		}
	}
	if frameOpcode(0x9) != "PING" || frameOpcode(0xA) != "PONG" || frameOpcode(0x2) != "BIN" {
		t.Error("frame opcode labels are wrong")
	}
}

func TestKernelDiagnosticsPlainRecordStaysQuiet(t *testing.T) {
	r := &localcapture.Record{Proto: "HTTP/1.1", Source: "capture"}
	if got := kernelDiagnostics(r, true); got != "" {
		t.Errorf("plain HTTP/1.1 session should add no sections, got %q", got)
	}
	if got := kernelDiagnostics(nil, false); got != "" {
		t.Errorf("nil record should be a no-op, got %q", got)
	}
}

func TestRefreshKernelViewsRules(t *testing.T) {
	c := newKernelController(t)
	first, err := c.proxy.Rules.Upsert(localcapture.Rule{
		Name: "拦截广告", Enabled: true, Kind: localcapture.RuleBlock,
		Match:  localcapture.RuleMatch{Host: "ads.example.com", Path: "/track"},
		Status: 403,
	})
	if err != nil {
		t.Fatalf("upsert rule 1: %v", err)
	}
	second, err := c.proxy.Rules.Upsert(localcapture.Rule{
		Name: "本地映射", Enabled: false, Kind: localcapture.RuleMapLocal,
		Match:    localcapture.RuleMatch{Host: "example.com"},
		FilePath: "/tmp/mock.json", Status: 200,
	})
	if err != nil {
		t.Fatalf("upsert rule 2: %v", err)
	}

	c.view = "rules"
	c.refreshKernelViews()
	rows := c.ex.rulesTable.Rows()
	if len(rows) != 2 {
		t.Fatalf("rules table has %d rows, want 2: %+v", len(rows), rows)
	}
	if rows[0][2] != "启用" || rows[1][2] != "停用" {
		t.Errorf("rule state column wrong: %+v", rows)
	}
	if !strings.Contains(rows[0][3], "ads.example.com") || !strings.Contains(rows[0][3], "/track") {
		t.Errorf("match column lost host or path: %+v", rows[0])
	}
	if len(c.ex.ruleIDs) != 2 || c.ex.ruleIDs[0] != first.ID || c.ex.ruleIDs[1] != second.ID {
		t.Errorf("ruleIDs are not aligned with rows: %+v", c.ex.ruleIDs)
	}
	if info := c.ex.rulesInfo.Text(); !strings.Contains(info, "规则 2 条") || !strings.Contains(info, "启用 1") {
		t.Errorf("rules info line is stale: %q", info)
	}

	// Toggling a rule must be visible on the next refresh, not just in the set.
	if ok, err := c.proxy.Rules.SetEnabled(first.ID, false); err != nil || !ok {
		t.Fatalf("disable rule: ok=%v err=%v", ok, err)
	}
	c.refreshKernelViews()
	if rows := c.ex.rulesTable.Rows(); rows[0][2] != "停用" {
		t.Errorf("disabled rule still rendered as enabled: %+v", rows[0])
	}
	if info := c.ex.rulesInfo.Text(); !strings.Contains(info, "启用 0") {
		t.Errorf("enabled count did not refresh: %q", info)
	}
}

func TestRefreshKernelViewsPausedDoesNotOverwriteEditor(t *testing.T) {
	c := newKernelController(t)
	defer c.proxy.Breakpoints.Close()
	pending, edits := startPausedExchange(t, c, "original-body")

	c.view = "paused"
	c.refreshKernelViews()
	rows := c.ex.pausedTable.Rows()
	if len(rows) != 1 || rows[0][0] != "#7" || rows[0][1] != "request" {
		t.Fatalf("paused table did not show the exchange: %+v", rows)
	}
	if len(c.ex.pausedIDs) != 1 || c.ex.pausedIDs[0] != pending.ID {
		t.Errorf("pausedIDs not aligned with rows: %+v", c.ex.pausedIDs)
	}
	if c.ex.pausedEditor.Value() == "" || !strings.Contains(c.ex.pausedEditor.Value(), "original-body") {
		t.Errorf("editor was not prefilled: %q", c.ex.pausedEditor.Value())
	}
	if info := c.ex.pausedInfo.Text(); !strings.Contains(info, "暂停 1 个") {
		t.Errorf("paused info line is stale: %q", info)
	}

	// A live refresh (the GUI polls it) must not wipe what the operator typed.
	c.ex.pausedEditor.SetValue(c.ex.pausedEditor.Value() + "\noperator typing")
	typed := c.ex.pausedEditor.Value()
	c.refreshKernelViews()
	if got := c.ex.pausedEditor.Value(); got != typed {
		t.Errorf("refresh overwrote an in-progress edit:\ngot  %q\nwant %q", got, typed)
	}

	if !c.proxy.Breakpoints.Resolve(pending.ID, localcapture.BreakDrop, localcapture.BreakEdit{}) {
		t.Fatal("Resolve returned false")
	}
	<-edits
	c.refreshKernelViews()
	if len(c.ex.pausedTable.Rows()) != 0 {
		t.Error("resolved exchange still listed as paused")
	}
	if c.ex.pausedEditor.Value() != "" || c.ex.pausedSelected != "" {
		t.Error("editor state was not cleared after the last pending exchange resolved")
	}
}
