package panel

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The rule editor is a JSON document, so response-side rewrite fields must
// round-trip from the GUI into RuleSet and then actually fire on a live
// proxied response.
func TestRuleEditorRoundTripsResponseRewrite(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Rules.SetPath(t.TempDir() + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	c.setView("rules")
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.ex.ruleEditor.SetValue(editorRuleJSON(t, localcapture.Rule{
		Name: "响应重写", Enabled: true, Kind: localcapture.RuleRewrite,
		Match:          localcapture.RuleMatch{Host: "127.0.0.1"},
		SetRespHeaders: map[string]string{"X-Rewritten": "yes"},
		StatusRewrite:  203,
		BodyRewrite:    "rewritten body",
	}))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	rules := c.proxy.Rules.List()
	if len(rules) != 1 || rules[0].StatusRewrite != 203 ||
		rules[0].BodyRewrite != "rewritten body" ||
		rules[0].SetRespHeaders["X-Rewritten"] != "yes" {
		t.Fatalf("response rewrite did not reach RuleSet: %+v", rules)
	}
	if !strings.Contains(c.ex.ruleEditorInfo.Text(), "响应重写") {
		t.Errorf("editor hint does not advertise response rewrites: %q", c.ex.ruleEditorInfo.Text())
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("original body"))
	}))
	t.Cleanup(origin.Close)
	if err := c.proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.proxy.Stop()
	u, err := url.Parse("http://" + c.proxy.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	resp, err := client.Get(origin.URL + "/rewrite")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 203 || string(body) != "rewritten body" ||
		resp.Header.Get("X-Rewritten") != "yes" {
		t.Fatalf("GUI-created rule did not fire: %d %q %+v", resp.StatusCode, body, resp.Header)
	}
}
