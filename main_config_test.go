package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxyware/capture"
)

// The guide is a pure query: no listener, no CA file, no GUI. Capture stdout
// so the test asserts the actual operator-facing text.
func TestPrintSystemProxyGuideIsReadOnly(t *testing.T) {
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	callErr := printSystemProxyGuide("127.0.0.1:8888")
	_ = w.Close()
	os.Stdout = old
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if callErr != nil {
		t.Fatalf("printSystemProxyGuide: %v", callErr)
	}
	for _, want := range []string{"8888", "proxy.pac", "PAC"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("guide output missing %q:\n%s", want, out)
		}
	}
}

// A process-level check catches the original regression: the flag printed the
// guide but then fell through into GUI initialisation and blocked forever.
func TestSystemProxyGuideExitsWithoutGUI(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "proxyware-guide")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guide binary: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-system-proxy-guide")
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatal("-system-proxy-guide did not exit; it is still starting the GUI or proxy")
	}
	if err != nil {
		t.Fatalf("-system-proxy-guide failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "proxy.pac") {
		t.Errorf("guide output is empty or wrong:\n%s", out)
	}
}

func TestConfigureProxyWiresEveryKernelFeature(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rulesPath, []byte(`[
  {"id":"rule-1","name":"示例屏蔽","enabled":true,"kind":"block","match":{"path":"/x"},"status":403}
]`), 0644); err != nil {
		t.Fatal(err)
	}
	bpPath := filepath.Join(dir, "breakpoints.json")
	if err := os.WriteFile(bpPath, []byte(`[
  {"id":"bp-1","name":"示例断点","enabled":true,"phase":"request","path":"/y"}
]`), 0644); err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(dir, "ca")
	spool := filepath.Join(dir, "bodies")

	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{
		InsecureUpstream: true,
		RulesFile:        rulesPath,
		BreakpointsFile:  bpPath,
		BreakTimeout:     90 * time.Second,
		SpoolDir:         spool,
		MITM:             true,
		CADir:            caDir,
		MITMHosts:        "example.com",
		MITMBypass:       "bank.example.com",
	}); err != nil {
		t.Fatalf("configureProxy: %v", err)
	}
	if !p.MITMEnabled() || p.CA() == nil {
		t.Error("MITM was not enabled")
	}
	if _, err := os.Stat(filepath.Join(caDir, "proxyware-ca.pem")); err != nil {
		t.Errorf("CA certificate not created: %v", err)
	}
	if p.SpoolDir() != spool {
		t.Errorf("spool dir = %q", p.SpoolDir())
	}
	if p.Rules.Path() != rulesPath || len(p.Rules.List()) != 1 {
		t.Errorf("rules not loaded: path=%q list=%+v", p.Rules.Path(), p.Rules.List())
	}
	if len(p.Breakpoints.List()) != 1 {
		t.Errorf("breakpoints not loaded: %+v", p.Breakpoints.List())
	}
	if got := p.Breakpoints.Timeout(); got != 90*time.Second {
		t.Errorf("breakpoint timeout = %v, want 90s (kernel flag was not wired)", got)
	}
	if info, err := os.Stat(spool); err != nil || !info.IsDir() {
		t.Errorf("spool dir was not created by configureProxy: %v", err)
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" a.com , , b.com ")
	if len(got) != 2 || got[0] != "a.com" || got[1] != "b.com" {
		t.Errorf("splitList = %v", got)
	}
	if len(splitList("")) != 0 {
		t.Error("empty string should produce no entries")
	}
}

func TestRunCheckWritesReports(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "sessions.csv")
	mdPath := filepath.Join(dir, "report.md")
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	if code := runCheck(store, proxy, replayOptions{ReportCSV: csvPath, ReportMD: mdPath}); code != 0 {
		t.Fatalf("runCheck = %d", code)
	}
	csvData, err := os.ReadFile(csvPath)
	if err != nil || !strings.Contains(string(csvData), "method") {
		t.Errorf("CSV report missing: %v %s", err, csvData)
	}
	mdData, err := os.ReadFile(mdPath)
	if err != nil || !strings.Contains(string(mdData), "抓包会话报告") {
		t.Errorf("Markdown report missing: %v %s", err, mdData)
	}
}
