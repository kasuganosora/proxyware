package capture

import (
	"net/http"
	"testing"
	"time"
)

func breakpointConditionRequest() *http.Request {
	req, _ := http.NewRequest("POST", "http://api.example.com/v1/orders?debug=1", nil)
	req.Header.Set("X-Client", "ios/17.2")
	return req
}

// Breakpoints and Rewrite rules must agree on what a condition means. A
// breakpoint that only fires on a header/body/regex/negated condition is a
// Proxyman-style conditional breakpoint.
func TestBreakpointRuleUsesRuleMatchConditions(t *testing.T) {
	req := breakpointConditionRequest()
	base := BreakpointRule{Name: "b", Enabled: true, Phase: BreakBoth}
	cases := []struct {
		name string
		rule BreakpointRule
		body []byte
		want bool
	}{
		{"legacy host/path", func() BreakpointRule { r := base; r.Host = "api.example"; r.Path = "/v1"; return r }(), nil, true},
		{"path wildcard", func() BreakpointRule { r := base; r.Path = "/v1/*"; return r }(), nil, true},
		{"path wildcard miss", func() BreakpointRule { r := base; r.Path = "/v2/*"; return r }(), nil, false},
		{"header", func() BreakpointRule {
			r := base
			r.Headers = map[string]string{"X-Client": "^ios"}
			r.Regex = true
			return r
		}(), nil, true},
		{"header miss", func() BreakpointRule { r := base; r.Headers = map[string]string{"X-Missing": ""}; return r }(), nil, false},
		{"body", func() BreakpointRule { r := base; r.Body = "SECRET"; return r }(), []byte(`{"card":"secret-token"}`), true},
		{"body miss", func() BreakpointRule { r := base; r.Body = "SECRET"; return r }(), []byte(`{"card":"other"}`), false},
		{"regex path", func() BreakpointRule { r := base; r.Path = `/v\d/orders`; r.Regex = true; return r }(), nil, true},
		{"negate", func() BreakpointRule { r := base; r.Method = "GET"; r.Negate = true; return r }(), nil, true},
		{"negate miss", func() BreakpointRule { r := base; r.Method = "POST"; r.Negate = true; return r }(), nil, false},
		{"disabled", func() BreakpointRule { r := base; r.Enabled = false; return r }(), nil, false},
		{"wrong phase", func() BreakpointRule { r := base; r.Phase = BreakRequest; return r }(), nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.rule.matches("response", req, tc.body); got != tc.want {
				t.Errorf("matches = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBreakpointConditionValidationAndDetachedCopies(t *testing.T) {
	bad := BreakpointRule{Name: "b", Enabled: true, Phase: BreakBoth,
		Regex: true, Path: "["}
	if err := bad.Validate(); err == nil {
		t.Error("invalid breakpoint regex accepted")
	}
	bad = BreakpointRule{Name: "b", Enabled: true, Phase: BreakBoth,
		Headers: map[string]string{"Bad Key": ""}}
	if err := bad.Validate(); err == nil {
		t.Error("invalid breakpoint header accepted")
	}
	p := NewProxy("127.0.0.1:0", NewStore())
	headers := map[string]string{"X-Client": "^ios"}
	_, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "cond", Enabled: true, Phase: BreakRequest,
		Headers: headers, Regex: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	headers["X-Client"] = "mutated"
	if got := p.Breakpoints.List()[0].Headers["X-Client"]; got != "^ios" {
		t.Errorf("Upsert kept the caller's map: %q", got)
	}
	listed := p.Breakpoints.List()
	listed[0].Headers["X-Client"] = "mutated-again"
	if got := p.Breakpoints.List()[0].Headers["X-Client"]; got != "^ios" {
		t.Errorf("List returned a shared map: %q", got)
	}
}

// The response pipeline checks for a breakpoint BEFORE buffering the body.
// A body-condition breakpoint must survive that pre-check and then be
// decided against the real preview in Intercept.
func TestResponseBreakpointWithBodyConditionFires(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	p.Breakpoints.SetTimeout(3 * time.Second)
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "pause-secret", Enabled: true, Phase: BreakResponse,
		Body: "secret-token",
	}); err != nil {
		t.Fatal(err)
	}
	req := breakpointConditionRequest()
	resp := &http.Response{StatusCode: 200, Header: http.Header{}}
	if !p.Breakpoints.hasResponseRule(req) {
		t.Fatal("body-condition breakpoint was lost by the pre-check")
	}
	type outcome struct {
		name string
	}
	ch := make(chan outcome, 1)
	go func() {
		_, _, name := p.Breakpoints.Intercept("response", 1, req, resp, []byte(`{"card":"secret-token"}`))
		ch <- outcome{name: name}
	}()
	var pending []PendingBreak
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		pending = p.Breakpoints.PendingList()
		if len(pending) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatal("body condition did not pause the response")
	}
	if !p.Breakpoints.Resolve(pending[0].ID, BreakContinue, BreakEdit{}) {
		t.Fatal("resolve failed")
	}
	select {
	case got := <-ch:
		if got.name != "pause-secret" {
			t.Errorf("intercept name = %q", got.name)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("intercept did not return after resolve")
	}
	// A negated body condition must also pass the pre-check conservatively.
	if err := p.Breakpoints.Replace([]BreakpointRule{{
		Name: "pause-other", Enabled: true, Phase: BreakResponse,
		Body: "secret-token", Negate: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if !p.Breakpoints.hasResponseRule(req) {
		t.Error("negated body condition was lost by the pre-check")
	}
	// The same body that satisfies the positive condition must NOT pause a
	// negated rule; this completes without waiting for the timeout.
	_, _, name := p.Breakpoints.Intercept("response", 2, req, resp,
		[]byte(`{"card":"secret-token"}`))
	if name != "" {
		t.Errorf("negated condition returned %q before being resolved", name)
	}
}
