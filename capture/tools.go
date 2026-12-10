package capture

import (
	"net/http"
	"sync"
)

// One-click network tools, the Charles/Proxyman "No Caching" and "Block
// Cookies" toggles. They live on the Proxy (not in RuleSet) because they are
// global switches that must be visible to the GUI even when no rules file is
// configured, and because they apply to both halves of every exchange.
const (
	ToolNoCaching    = "无缓存"
	ToolBlockCookies = "屏蔽 Cookie"
)

type toolState struct {
	mu           sync.RWMutex
	noCaching    bool
	blockCookies bool
}

func (s *toolState) set(noCaching, blockCookies bool) {
	s.mu.Lock()
	s.noCaching, s.blockCookies = noCaching, blockCookies
	s.mu.Unlock()
}

func (s *toolState) snapshot() (bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.noCaching, s.blockCookies
}

func (p *Proxy) SetNoCaching(on bool) {
	p.tools.mu.Lock()
	p.tools.noCaching = on
	p.tools.mu.Unlock()
}

func (p *Proxy) NoCaching() bool {
	p.tools.mu.RLock()
	defer p.tools.mu.RUnlock()
	return p.tools.noCaching
}

func (p *Proxy) SetBlockCookies(on bool) {
	p.tools.mu.Lock()
	p.tools.blockCookies = on
	p.tools.mu.Unlock()
}

func (p *Proxy) BlockCookies() bool {
	p.tools.mu.RLock()
	defer p.tools.mu.RUnlock()
	return p.tools.blockCookies
}

// SetTools changes both toggles atomically so a GUI editor save cannot be
// observed half-applied by an in-flight request.
func (p *Proxy) SetTools(noCaching, blockCookies bool) {
	p.tools.set(noCaching, blockCookies)
}

// Tools reports the currently enabled tool names, in a stable order.
func (p *Proxy) Tools() []string {
	noCache, block := p.tools.snapshot()
	var out []string
	if noCache {
		out = append(out, ToolNoCaching)
	}
	if block {
		out = append(out, ToolBlockCookies)
	}
	return out
}

func (e *exchange) addTool(name string) {
	for _, t := range e.tools {
		if t == name {
			return
		}
	}
	e.tools = append(e.tools, name)
}

// applyRequestTools strips conditional/cache/cookie request headers. It runs
// after ordered rules and before the request breakpoint, so the operator
// edits exactly what will be sent upstream.
func (p *Proxy) applyRequestTools(e *exchange, req *http.Request) {
	noCache, block := p.tools.snapshot()
	if !noCache && !block {
		return
	}
	if noCache {
		e.addTool(ToolNoCaching)
		for _, k := range []string{"If-None-Match", "If-Modified-Since", "Cache-Control", "Pragma"} {
			req.Header.Del(k)
		}
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("Pragma", "no-cache")
	}
	if block {
		e.addTool(ToolBlockCookies)
		req.Header.Del("Cookie")
	}
}

// applyResponseTools removes the headers that let a client cache the reply
// and drops Set-Cookie. It runs after response rewrite rules and before the
// response breakpoint.
func (p *Proxy) applyResponseTools(e *exchange, resp *http.Response) {
	noCache, block := p.tools.snapshot()
	if !noCache && !block {
		return
	}
	if noCache {
		e.addTool(ToolNoCaching)
		for _, k := range []string{"ETag", "Last-Modified", "Expires", "Cache-Control", "Pragma"} {
			resp.Header.Del(k)
		}
		resp.Header.Set("Cache-Control", "no-store, no-cache, must-revalidate")
		resp.Header.Set("Pragma", "no-cache")
		resp.Header.Set("Expires", "0")
	}
	if block {
		e.addTool(ToolBlockCookies)
		resp.Header.Del("Set-Cookie")
	}
}
