package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func matchTestRequest() (*http.Request, []byte) {
	req, _ := http.NewRequest("POST", "http://api.example.com/v1/orders?debug=1", nil)
	req.Header.Set("X-Client", "ios/17.2")
	req.Header.Add("X-Trace", "alpha")
	req.Header.Add("X-Trace", "beta")
	return req, []byte(`{"card":"secret-token","amount":12}`)
}

func TestRuleMatchConditions(t *testing.T) {
	req, body := matchTestRequest()
	cases := []struct {
		name  string
		match RuleMatch
		want  bool
	}{
		{"host substring", RuleMatch{Host: "API.example"}, true},
		{"host miss", RuleMatch{Host: "other.example"}, false},
		{"path wildcard", RuleMatch{Path: "/v1/*"}, true},
		{"path wildcard miss", RuleMatch{Path: "/v2/*"}, false},
		{"method", RuleMatch{Method: "post"}, true},
		{"method miss", RuleMatch{Method: "GET"}, false},
		{"header presence", RuleMatch{Headers: map[string]string{"x-client": ""}}, true},
		{"header value", RuleMatch{Headers: map[string]string{"X-Client": "IOS/17"}}, true},
		{"header multi-value", RuleMatch{Headers: map[string]string{"X-Trace": "beta"}}, true},
		{"header missing", RuleMatch{Headers: map[string]string{"X-Absent": ""}}, false},
		{"header value miss", RuleMatch{Headers: map[string]string{"X-Client": "android"}}, false},
		{"body substring", RuleMatch{Body: "SECRET-TOKEN"}, true},
		{"body miss", RuleMatch{Body: "refund"}, false},
		{"conjunction", RuleMatch{Host: "api", Method: "POST", Body: "amount"}, true},
		{"conjunction fails", RuleMatch{Host: "api", Method: "PUT", Body: "amount"}, false},
		{"negate", RuleMatch{Method: "GET", Negate: true}, true},
		{"negate miss", RuleMatch{Method: "POST", Negate: true}, false},
		{"empty negate stays match-all", RuleMatch{Negate: true}, true},
		{"regex host", RuleMatch{Host: `^api\.example\.com$`, Regex: true}, true},
		{"regex path", RuleMatch{Path: `/v\d/orders`, Regex: true}, true},
		{"regex body", RuleMatch{Body: `"amount":\d+`, Regex: true}, true},
		{"regex header", RuleMatch{Headers: map[string]string{"X-Client": `^ios/`}, Regex: true}, true},
		{"regex miss", RuleMatch{Path: `^/v2/`, Regex: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.match.matches(req, body); got != tc.want {
				t.Errorf("matches = %v, want %v (%+v)", got, tc.want, tc.match)
			}
		})
	}
}

// CONNECT has no path and no body; its authority takes the place of the path
// and header conditions must still work on the handshake request.
func TestRuleMatchConditionsOnTunnel(t *testing.T) {
	req, _ := http.NewRequest("CONNECT", "http://api.example.com:443", nil)
	req.Host = "api.example.com:443"
	req.Header.Set("Proxy-Authorization", "Basic abc")
	if !(RuleMatch{Path: "example.com:443"}).matchesTunnel(req) {
		t.Error("tunnel path condition should match the authority")
	}
	if !(RuleMatch{Headers: map[string]string{"Proxy-Authorization": "Basic"}}).matchesTunnel(req) {
		t.Error("tunnel header condition did not match")
	}
	if (RuleMatch{Body: "anything"}).matchesTunnel(req) {
		t.Error("a body condition must not match a bodyless CONNECT")
	}
	if (RuleMatch{Method: "CONNECT", Negate: true}).matchesTunnel(req) {
		t.Error("negated CONNECT method should not match CONNECT")
	}
}

func TestRuleMatchValidationAndCloning(t *testing.T) {
	base := Rule{Name: "r", Enabled: true, Kind: RuleBlock}
	bad := []Rule{
		func() Rule { r := base; r.Match.Headers = map[string]string{"Bad Key": ""}; return r }(),
		func() Rule { r := base; r.Match.Regex = true; r.Match.Path = "["; return r }(),
		func() Rule {
			r := base
			r.Match.Regex = true
			r.Match.Headers = map[string]string{"X-A": "("}
			return r
		}(),
		func() Rule { r := base; r.Match.Regex = true; r.Match.Host = strings.Repeat("a", 300); return r }(),
	}
	for _, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("invalid match accepted: %+v", r.Match)
		}
	}
	good := base
	good.Match = RuleMatch{Path: `^/v\d/`, Regex: true,
		Headers: map[string]string{"X-Client": "^ios"}, Body: "secret", Negate: true}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid match rejected: %v", err)
	}
	cl := cloneRule(good)
	cl.Match.Headers["X-Client"] = "changed"
	if good.Match.Headers["X-Client"] != "^ios" {
		t.Error("cloneRule shares the match header map with the original")
	}
}

// A body condition is only useful if the exchange pipeline actually passes
// the captured request body into the rule engine, without consuming the
// live request stream.
func TestBodyMatchRuleThroughProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte("upstream ok"))
	}))
	t.Cleanup(origin.Close)
	p, store := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "block-secret", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Method: "POST", Body: "secret-token"}, Status: 403, Body: "blocked by body rule",
	}); err != nil {
		t.Fatal(err)
	}
	client := clientThrough(t, p)
	post := func(payload string) (int, string) {
		t.Helper()
		resp, err := client.Post(origin.URL+"/submit", "application/json", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	if code, body := post(`{"card":"secret-token"}`); code != 403 || body != "blocked by body rule" {
		t.Fatalf("body rule did not fire: %d %q", code, body)
	}
	if code, body := post(`{"card":"other"}`); code != 200 || body != "upstream ok" {
		t.Fatalf("body rule fired on the wrong request: %d %q", code, body)
	}
	recs := store.Snapshot()
	if len(recs) != 2 {
		t.Fatalf("record count = %d", len(recs))
	}
	if len(recs[0].RuleHits) != 1 || recs[0].RuleHits[0] != "block-secret" {
		t.Errorf("blocked session hits = %v", recs[0].RuleHits)
	}
	if len(recs[1].RuleHits) != 0 {
		t.Errorf("allowed session hits = %v", recs[1].RuleHits)
	}
}
