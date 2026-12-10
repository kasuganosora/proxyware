package panel

import (
	"testing"

	localcapture "proxyware/capture"
)

// The search box and -filter share ParseFilter; header:/cookie: keys must
// reach the visible row set from the GUI as well as the CLI.
func TestHeaderAndCookieKeysReachVisibleRows(t *testing.T) {
	c := newKernelController(t)
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/first", Status: "200",
			ReqHeaders: []localcapture.Header{{Key: "Cookie", Value: "sid=abc"},
				{Key: "X-Trace", Value: "alpha"}}},
		{Method: "GET", Host: "api.example.com", Path: "/second", Status: "200",
			RespHeaders: []localcapture.Header{{Key: "ETag", Value: `"v2"`}}},
	} {
		c.store.Add(r)
	}
	c.refresh()
	c.place(1280, 800)
	for _, tc := range []struct{ query, path string }{
		{"header:x-trace", "/first"},
		{"hdr:alpha", "/first"},
		{"header:etag", "/second"},
		{"cookie:sid=abc", "/first"},
		{"alpha", "/first"}, // free text now includes headers
	} {
		c.setQuery(tc.query)
		if len(c.visible) != 1 || c.records[c.visible[0]].Path != tc.path {
			t.Errorf("%q => %d visible rows, first %q", tc.query, len(c.visible),
				func() string {
					if len(c.visible) == 0 {
						return ""
					}
					return c.records[c.visible[0]].Path
				}())
		}
	}
	c.setQuery("header:x-trace")
	if len(c.visible) != 1 || c.records[c.visible[0]].Path != "/first" {
		t.Error("final query did not restore the header-matched row")
	}
}
