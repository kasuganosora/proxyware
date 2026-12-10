package panel

import (
	"testing"
	"time"

	"proxyware/capture"

	imagecapture "github.com/kasuganosora/ui/render/capture"
)

// listFixture is the visual comparison set for the Proxyman session list:
// POST/GET/CONNECT traffic, 2xx/4xx/5xx codes, tunnels, rule hits and notes,
// spread over a few seconds so Time/Duration/Request/Response all have data.
func listFixture(t *testing.T, c *Controller, store *capture.Store) {
	t.Helper()
	type row struct {
		method, host, path, status, client string
		dur                                time.Duration
		req, resp                          int
		tunnel, mitm                       bool
		note                               string
		tools                              []string
	}
	rows := []row{
		{"POST", "browser-intake-datadoghq.com", "/api/v2/rum?ddsource=browser", "202", "Google Chrome", 501 * time.Millisecond, 15800, 53, false, true, "", nil},
		{"POST", "browser-intake-datadoghq.com", "/api/v2/rum?ddsource=browser", "202", "Google Chrome", 141 * time.Millisecond, 15200, 53, false, true, "", nil},
		{"POST", "browser-intake-datadoghq.com", "/api/v2/rum?ddsource=browser", "202", "Google Chrome", 147 * time.Millisecond, 15600, 53, false, true, "", nil},
		{"POST", "www.producthunt.com", "/cdn-cgi/rum?", "204", "Google Chrome", 21 * time.Millisecond, 15800, 53, false, true, "重点排查", []string{"无缓存"}},
		{"POST", "browser-intake-datadoghq.com", "/api/v2/rum?ddsource=browser", "202", "Google Chrome", 407 * time.Millisecond, 8080, 53, false, true, "", nil},
		{"POST", "browser-intake-datadoghq.com", "/api/v2/rum?ddsource=browser", "202", "Google Chrome", 138 * time.Millisecond, 15000, 53, false, true, "", nil},
		{"POST", "browser-intake-datadoghq.com", "/api/v2/rum?ddsource=browser", "202", "Google Chrome", 129 * time.Millisecond, 15900, 53, false, true, "", nil},
		{"CONNECT", "www.google.com:443", "", "TUNNEL", "Spark", 25 * time.Millisecond, 0, 0, true, false, "", nil},
		{"GET", "api.github.com", "/repos/kasuganosora/ui", "200", "Google Chrome", 82 * time.Millisecond, 210, 4200, false, true, "", nil},
		{"GET", "cdn.jsdelivr.net", "/npm/react@18/umd/react.js", "404", "Google Chrome", 12 * time.Millisecond, 0, 620, false, true, "", nil},
		{"DELETE", "api.example.com", "/v1/items/42", "500", "curl", 900 * time.Millisecond, 12, 90, false, false, "", nil},
	}
	base := time.Date(2026, 12, 10, 22, 40, 3, 565000000, time.Local)
	for i, r := range rows {
		store.Add(&capture.Record{
			ID: i + 174, Method: r.method, Host: r.host, Path: r.path,
			URL: "https://" + r.host + r.path, Status: r.status,
			StartedAt: base.Add(time.Duration(i) * 333 * time.Millisecond),
			Duration:  r.dur, ReqSize: r.req, RespSize: r.resp,
			ClientAddr: r.client, Tunnel: r.tunnel, MITM: r.mitm,
			Note: r.note, Tools: r.tools, Proto: "HTTP/1.1",
		})
	}
	c.refresh()
}

// TestProxymanListFrame writes a real Metal frame of the session list so the
// rendered columns, badges and row rhythm can be compared with the reference.
func TestProxymanListFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	listFixture(t, c, store)
	c.selected = c.indexOfID(177)
	c.loadedKey = ""
	c.Layout(env.tree, root, 1280, 800)
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_list.png"); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("list frame looks blank: %d distinct colors", n)
	}
}
