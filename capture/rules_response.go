package capture

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

func (r Rule) hasRequestRewrite() bool {
	return len(r.SetHeaders) > 0 || len(r.DelHeaders) > 0 || r.PathRewrite != ""
}

// hasResponseRewrite reports whether a rewrite rule actually acts on the
// response half. Rules with only request-side fields must not be reported as
// response hits (they already fired in RuleSet.Apply).
func (r Rule) hasResponseRewrite() bool {
	return len(r.SetRespHeaders) > 0 || len(r.DelRespHeaders) > 0 ||
		r.StatusRewrite != 0 || r.BodyRewrite != ""
}

// ApplyResponse runs response-side rewrite rules in list order against a real
// upstream response. It mutates resp in place because the shared exchange
// pipeline captures headers, status and body directly from that object; the
// returned names are recorded as rule hits on the session.
//
// Body rewrite closes the original upstream body before replacing it, sets a
// precise Content-Length and drops Transfer-Encoding: otherwise a chunked
// upstream reply would keep announcing the old framing and the client would
// see a truncated or hanging response.
func (s *RuleSet) ApplyResponse(req *http.Request, resp *http.Response) []string {
	if s == nil || resp == nil {
		return nil
	}
	var hits []string
	for _, r := range s.List() {
		if !r.Enabled || r.Kind != RuleRewrite || !r.hasResponseRewrite() ||
			!r.Match.matches(req, nil) {
			continue
		}
		hits = append(hits, r.Name)
		for k, v := range r.SetRespHeaders {
			resp.Header.Set(k, v)
		}
		for _, k := range r.DelRespHeaders {
			resp.Header.Del(k)
		}
		if r.StatusRewrite != 0 {
			resp.StatusCode = r.StatusRewrite
			resp.Status = fmt.Sprintf("%d %s", r.StatusRewrite, http.StatusText(r.StatusRewrite))
		}
		if r.BodyRewrite != "" {
			body := []byte(r.BodyRewrite)
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(body))
			resp.ContentLength = int64(len(body))
			resp.TransferEncoding = nil
			resp.Header.Del("Transfer-Encoding")
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	return hits
}
