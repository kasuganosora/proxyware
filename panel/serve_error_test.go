package panel

import (
	"errors"
	"net"
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

func serveErrorEnv(t *testing.T) (*Controller, *core.Tree, widget.Widget, *localcapture.Proxy) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	tree.SetLayout(tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.Layout(tree, root, 1280, 800)
	return c, tree, root, proxy
}

// The GUI used to keep claiming 监听中 after the listener died, and the
// toggle button offered 暂停抓包 rather than a way back.
func TestServeFailureSurfacesInGUI(t *testing.T) {
	c, _, _, _ := serveErrorEnv(t)
	c.serveErrText = "accept tcp 127.0.0.1:64137: use of closed network connection"
	c.updateState()
	if !strings.Contains(c.stateText.Text(), "代理已断开") {
		t.Fatalf("state text = %q, want a disconnected label", c.stateText.Text())
	}
	if c.toggleBtn.Content() != "重新启动" {
		t.Fatalf("toggle button = %q, want 重新启动", c.toggleBtn.Content())
	}
	if c.stateText.Color() != redClr {
		t.Fatal("disconnected state is not highlighted")
	}
	c.updateStatus()
	if !strings.Contains(c.statusText.Text(), "已断开") {
		t.Fatalf("status line = %q, want 已断开", c.statusText.Text())
	}
	if strings.Contains(c.statusText.Text(), "监听中") {
		t.Fatalf("status line still claims the listener is up: %q", c.statusText.Text())
	}
}

// The error must be reported by the injected state source, not just painted
// into serveErrText: the toggle handler calls syncServeError() first, so a
// hand-written string would be cleared before any branch is chosen.
func TestRestartFromServeFailure(t *testing.T) {
	c, tree, root, proxy := serveErrorEnv(t)
	boom := errors.New("accept tcp 127.0.0.1:64137: use of closed network connection")
	c.serveErrorFn = func() error {
		if proxy.Running() {
			return nil
		}
		return boom
	}
	c.Layout(tree, root, 1280, 800)
	if c.toggleBtn.Content() != "重新启动" {
		t.Fatalf("toggle button = %q before restart", c.toggleBtn.Content())
	}

	core.NewDispatcher(tree).Dispatch(c.toggleBtn.ElementID(), &event.Event{
		Type: event.MouseClick, Button: event.MouseButtonLeft,
	})
	if c.serveErrText != "" {
		t.Fatalf("restart kept the GUI error state: %q", c.serveErrText)
	}
	if !proxy.Running() {
		t.Fatal("restart did not bind a listener")
	}
	if c.toggleBtn.Content() != "暂停抓包" {
		t.Fatalf("toggle button = %q after restart", c.toggleBtn.Content())
	}
	c.updateStatus()
	if !strings.Contains(c.statusText.Text(), "监听中") {
		t.Fatalf("status line = %q after restart", c.statusText.Text())
	}
	if err := proxy.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

// Layout is the only per-frame hook; it must notice a Serve() exit even when
// no store notification or user input arrives, and recover on restart.
func TestLayoutSyncsServeError(t *testing.T) {
	c, tree, root, proxy := serveErrorEnv(t)
	if err := proxy.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer proxy.Stop()
	c.Layout(tree, root, 1280, 800)
	if changed := c.syncServeError(); changed {
		t.Fatal("healthy proxy reported a serve error")
	}
	if !strings.Contains(c.stateText.Text(), "运行中") {
		t.Fatalf("healthy state text = %q", c.stateText.Text())
	}

	boom := errors.New("accept tcp 127.0.0.1:64137: use of closed network connection")
	c.serveErrorFn = func() error { return boom }
	c.Layout(tree, root, 1280, 800)
	if c.serveErrText != boom.Error() {
		t.Fatalf("Layout did not mirror the serve error: %q", c.serveErrText)
	}
	if !strings.Contains(c.stateText.Text(), "代理已断开") {
		t.Fatalf("Layout left stale state text: %q", c.stateText.Text())
	}
	if c.toggleBtn.Content() != "重新启动" {
		t.Fatalf("toggle button = %q", c.toggleBtn.Content())
	}
	if !strings.Contains(c.statusText.Text(), "已断开") ||
		strings.Contains(c.statusText.Text(), "监听中") {
		t.Fatalf("status line = %q", c.statusText.Text())
	}

	c.serveErrorFn = proxy.ServeError
	c.Layout(tree, root, 1280, 800)
	if c.serveErrText != "" {
		t.Fatal("Layout did not reconcile a stale error with a healthy proxy")
	}
	if !strings.Contains(c.stateText.Text(), "运行中") {
		t.Fatalf("state text after restart = %q", c.stateText.Text())
	}
}

// When a restart cannot bind (the port was taken while the proxy was down),
// the operator must see a restart-specific failure rather than the generic
// startup error. This is the one path that distinguishes the 重新启动 branch
// from the ordinary paused state.
func TestRestartFailureReportsRestartError(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy(occupied.Addr().String(), store)
	c, root := newController(t, tree, cfg, store, proxy)
	tree.SetLayout(tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	boom := errors.New("accept tcp: use of closed network connection")
	c.serveErrorFn = func() error { return boom }
	c.Layout(tree, root, 1280, 800)
	if c.toggleBtn.Content() != "重新启动" {
		t.Fatalf("toggle button = %q, want 重新启动", c.toggleBtn.Content())
	}

	core.NewDispatcher(tree).Dispatch(c.toggleBtn.ElementID(), &event.Event{
		Type: event.MouseClick, Button: event.MouseButtonLeft,
	})
	select {
	case msg := <-c.messages:
		if !strings.Contains(msg, "重启失败") {
			t.Fatalf("message = %q, want a restart-specific failure", msg)
		}
	default:
		t.Fatal("no message posted for a failed restart")
	}
	if proxy.Running() {
		t.Fatal("failed restart claimed the proxy is running")
	}
	if c.stateText.Text() != "▲ 代理已断开 · 点「重新启动」" {
		t.Fatalf("state text = %q after failed restart", c.stateText.Text())
	}
}
