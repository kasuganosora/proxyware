package panel

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"
)

func clickMenuItem(t *testing.T, c *Controller, label string) {
	t.Helper()
	c.buildContextMenu()
	for _, it := range c.ex.ctxMenu.Items() {
		if it.Label == label {
			if it.Disabled {
				t.Fatalf("menu item %q is disabled", label)
			}
			it.OnClick()
			return
		}
	}
	t.Fatalf("menu item %q not found", label)
}

// Creating a block rule from a session must go through the same persisted
// RuleSet the proxy reads, so the very next request to that path is blocked.
func TestBlockRuleFromSelectedSession(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Rules.SetPath(t.TempDir() + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	if err := c.proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.proxy.Stop()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "origin reached")
	}))
	defer origin.Close()
	store := c.store
	store.Add(&localcapture.Record{Method: "GET", Host: "api.example.com", Path: "/api/orders", Status: "200"})
	store.Add(&localcapture.Record{Method: "GET", Host: "api.example.com", Path: "/health", Status: "200"})
	c.refresh()
	c.setView("rules")
	c.ex.menuRecord = c.records[0].ID

	clickMenuItem(t, c, "屏蔽此路径")

	rules := c.proxy.Rules.List()
	if len(rules) != 1 {
		t.Fatalf("rules = %+v, want 1 block rule", rules)
	}
	r := rules[0]
	if r.Kind != localcapture.RuleBlock || !r.Enabled || r.Status != 403 ||
		r.Match.Path != "/api/orders" {
		t.Errorf("unexpected rule: %+v", r)
	}
	if !strings.Contains(c.statusText.Text(), "规则 1") {
		t.Errorf("status line not refreshed: %q", c.statusText.Text())
	}
	if got := c.ex.rulesTable.RowCount(); got != 1 {
		t.Errorf("rules table shows %d rows, want 1", got)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已添加") {
		t.Errorf("message = %q", msg)
	}
	reloaded := localcapture.NewRuleSet()
	if err := reloaded.SetPath(c.proxy.Rules.Path()); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 1 || got[0].Match.Path != "/api/orders" {
		t.Errorf("persisted rule = %+v", got)
	}

	proxyURL, _ := url.Parse("http://" + c.proxy.ListenAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(origin.URL + "/api/orders")
	if err != nil {
		t.Fatalf("request through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 403 || string(body) != "blocked by Proxyware" {
		t.Errorf("blocked path returned %d %q", resp.StatusCode, body)
	}
	other, err := client.Get(origin.URL + "/health")
	if err != nil {
		t.Fatalf("unrelated request: %v", err)
	}
	_, _ = io.Copy(io.Discard, other.Body)
	_ = other.Body.Close()
	if other.StatusCode != 200 {
		t.Errorf("unrelated path was blocked: %d", other.StatusCode)
	}
}

// A CONNECT session has no request path: its Path holds the authority. The
// generated block rule must therefore stop the very next CONNECT handshake,
// not just sit in the rules table looking active.
func TestBlockRuleFromTunnelSessionBlocksConnect(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Rules.SetPath(t.TempDir() + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	if err := c.proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.proxy.Stop()
	c.store.Add(&localcapture.Record{
		Method: "CONNECT", Host: "api.example.com:443", Path: "api.example.com:443",
		Status: "TUNNEL", Tunnel: true,
	})
	c.refresh()
	c.ex.menuRecord = c.records[0].ID
	drainMessages(c)

	clickMenuItem(t, c, "屏蔽此路径")

	rules := c.proxy.Rules.List()
	if len(rules) != 1 {
		t.Fatalf("rules = %+v, want 1 block rule", rules)
	}
	r := rules[0]
	if r.Kind != localcapture.RuleBlock || !r.Enabled || r.Status != 403 ||
		r.Match.Path != "api.example.com:443" || r.Match.Method != "CONNECT" {
		t.Errorf("unexpected rule: %+v", r)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已添加") {
		t.Errorf("message = %q", msg)
	}
	reloaded := localcapture.NewRuleSet()
	if err := reloaded.SetPath(c.proxy.Rules.Path()); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 1 || got[0].Match.Path != "api.example.com:443" {
		t.Errorf("persisted rule = %+v", got)
	}

	status, body := connectThroughPanel(t, c, "api.example.com:443")
	if status != 403 || body != "blocked by Proxyware" {
		t.Errorf("blocked CONNECT returned %d %q", status, body)
	}
	if got := c.statusText.Text(); !strings.Contains(got, "规则 1") {
		t.Errorf("status line not refreshed: %q", got)
	}
}

// connectThroughPanel reads the raw CONNECT status line and body, because
// http.ReadResponse treats a response to CONNECT as bodyless.
func connectThroughPanel(t *testing.T, c *Controller, authority string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", c.proxy.ListenAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(conn)
	line, err := rd.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("bad status line %q", line)
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatal(err)
	}
	length := 0
	for {
		h, err := rd.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if h == "\r\n" || h == "\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(h), "content-length:") {
			length, _ = strconv.Atoi(strings.TrimSpace(h[len("content-length:"):]))
		}
	}
	body := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(rd, body); err != nil {
			t.Fatal(err)
		}
	}
	return status, string(body)
}
