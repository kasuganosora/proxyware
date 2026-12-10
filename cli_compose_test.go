package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

// Compose is a first-class CLI capability, not a shortcut that requires a
// captured #ID. Flags live in main(), so check both the declarations and the
// runCheck wiring against the real source.
func TestComposeFlagsAreDeclared(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, name := range []string{"compose-url", "compose-method", "compose-body", "compose-headers"} {
		if !strings.Contains(text, `flag.String("`+name+`"`) {
			t.Errorf("missing -%s", name)
		}
	}
	for _, want := range []string{
		"ComposeURL:        *composeURL", "composeFromCLI(proxy, opts)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer routes %q", want)
		}
	}
}

func TestComposeFromCLIReachesKernel(t *testing.T) {
	var gotMethod, gotHeader, gotBody string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotHeader = r.Header.Get("X-Composed")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte("composed ok"))
	}))
	t.Cleanup(origin.Close)
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := composeFromCLI(proxy, replayOptions{
		ComposeURL: origin.URL + "/created", ComposeMethod: "POST",
		ComposeBody: "hello", ComposeHeaders: "X-Composed: yes\n# ignored\n",
	}); err != nil {
		t.Fatalf("compose failed: %v", err)
	}
	if gotMethod != "POST" || gotHeader != "yes" || gotBody != "hello" {
		t.Errorf("origin saw %s / %q / %q", gotMethod, gotHeader, gotBody)
	}
	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("records = %d", len(recs))
	}
	r := recs[0]
	if r.Method != "POST" || r.Path != "/created" || r.ReplayOf != 0 ||
		!strings.EqualFold(r.Source, "replay") {
		t.Fatalf("composed session = %+v", r)
	}
	if r.Status != "200" || !strings.Contains(r.RespBody, "composed ok") {
		t.Errorf("composed response not captured: %+v", r)
	}
	// compose is a strict subset of replay: both go through ReplayCustom.
	if !r.Matches("flag:compose") || !r.Matches("flag:replay") {
		t.Errorf("compose provenance flags disagree: replay=%v compose=%v",
			r.Matches("flag:replay"), r.Matches("flag:compose"))
	}
}

func TestComposeRejectsBadHeadersAndURLs(t *testing.T) {
	proxy := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	for _, opt := range []replayOptions{
		{ComposeURL: "http://example.com/x", ComposeHeaders: "not-a-header"},
		{ComposeURL: "relative/path"},
	} {
		if err := composeFromCLI(proxy, opt); err == nil {
			t.Errorf("invalid compose accepted: %+v", opt)
		}
	}
}
