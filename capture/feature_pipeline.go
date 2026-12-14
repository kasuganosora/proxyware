package capture

import (
	"bytes"
	"io"
	"net/http"
)

// featureShort is a short-circuit result from the feature pipeline: either
// the exchange is dropped or a synthesised response replaces the upstream one.
type featureShort struct {
	drop bool
	resp *http.Response
}

// applyRequestFeatures runs ordered rules, JS scripts and mocks first, then
// a request breakpoint. Every layer sees the post-rule request so the
// operator edits what will actually be sent. Scripts and mocks can
// short-circuit the exchange with a synthesised response.
func (p *Proxy) applyRequestFeatures(ex *exchange, out *http.Request, reqCapture []byte) *featureShort {
	if p.Rules != nil {
		resp, hits := p.Rules.apply(out, reqCapture)
		ex.ruleHits = append(ex.ruleHits, hits...)
		if resp != nil {
			return &featureShort{resp: resp}
		}
	}
	if p.Scripts != nil {
		outcome := p.Scripts.applyRequest(out, reqCapture, ex.reqTrunc)
		ex.scriptHits = append(ex.scriptHits, outcome.hits...)
		ex.scriptResponse = append(ex.scriptResponse, outcome.response...)
		if outcome.resp != nil {
			return &featureShort{resp: outcome.resp}
		}
	}
	if p.Mocks != nil {
		resp, name := p.Mocks.Apply(out, reqCapture)
		if resp != nil {
			ex.mockHit = name
			return &featureShort{resp: resp}
		}
	}
	p.applyRequestTools(ex, out)
	if p.Breakpoints != nil {
		edit, action, name := p.Breakpoints.Intercept("request", ex.id, out, nil, reqCapture)
		if name != "" {
			ex.breakpoint = name
			if action == BreakDrop {
				return &featureShort{drop: true}
			}
			applyRequestEdit(out, edit)
		}
	}
	return nil
}

// applyResponseFeatures pauses an upstream response for editing. A response
// larger than the capture preview is never offered for body editing: replacing
// it with the preview would silently truncate what the client receives. Its
// bytes are still restored byte-for-byte via a MultiReader.
func (p *Proxy) applyResponseFeatures(ex *exchange, out *http.Request, resp *http.Response) *featureShort {
	// Response-side rewrite rules run before the breakpoint, so the operator
	// edits the bytes the client will actually receive. Rule hits from this
	// phase join the request-phase hits on the same session.
	if p.Rules != nil {
		ex.ruleHits = append(ex.ruleHits, p.Rules.ApplyResponse(out, resp)...)
	}
	// Scripts may edit status, headers or the body, or replace the reply via
	// ctx.mock(). Only buffer a response when an onResponse hook could fire,
	// and never allow a body rewrite of a truncated preview.
	if p.Scripts != nil && (len(ex.scriptResponse) > 0 || p.Scripts.hasResponseScript(out)) {
		preview, trunc, closer := responseScriptPreview(resp)
		outcome := p.Scripts.applyResponse(out, resp, preview, !trunc, closer, ex.scriptResponse)
		ex.scriptHits = append(ex.scriptHits, outcome.hits...)
		if outcome.resp != nil {
			return &featureShort{resp: outcome.resp}
		}
	}
	p.applyResponseTools(ex, resp)
	if p.Breakpoints == nil || !p.Breakpoints.hasResponseRule(out) {
		return nil
	}
	original := resp.Body
	prefix, trunc := readPreview(original, MaxBodyBytes)
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(prefix), original))
	if trunc {
		return nil
	}
	edit, action, name := p.Breakpoints.Intercept("response", ex.id, out, resp, prefix)
	if name == "" {
		return nil
	}
	ex.breakpoint = name
	if action == BreakDrop {
		return &featureShort{drop: true}
	}
	if edit.BodyEdited {
		_ = original.Close()
	}
	applyResponseEdit(resp, edit)
	return nil
}

// hasResponseRule is a cheap pre-check: without it every response would be
// buffered and re-wrapped even when no response breakpoint is configured.
func (m *BreakpointManager) hasResponseRule(req *http.Request) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.rules {
		if m.rules[i].matchesPotential("response", req) {
			return true
		}
	}
	return false
}
