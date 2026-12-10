package capture

import "testing"

func headerFilterSessions() []Record {
	return []Record{
		{ID: 1, Host: "api.example.com",
			ReqHeaders:  []Header{{Key: "X-Trace", Value: "alpha-123"}, {Key: "Cookie", Value: "sid=abc; theme=dark"}},
			RespHeaders: []Header{{Key: "Set-Cookie", Value: "token=xyz; Path=/"}},
			Note:        "alpha-123"},
		{ID: 2, Host: "web.example.com",
			ReqHeaders:  []Header{{Key: "X-Trace", Value: "beta-456"}},
			RespHeaders: []Header{{Key: "ETag", Value: `"v2"`}}},
		{ID: 3, Host: "other.example.com"},
	}
}

func headerFilterIDs(query string) []int {
	var ids []int
	for _, r := range FilterRecords(headerFilterSessions(), query) {
		ids = append(ids, r.ID)
	}
	return ids
}

// Proxyman's filter bar can search header names and values, not just URLs
// and bodies. The free-text haystack and the structured keys must agree.
func TestHeaderAndCookieFilterKeys(t *testing.T) {
	cases := []struct {
		query string
		want  []int
	}{
		{"header:x-trace", []int{1, 2}},
		{"hdr:alpha-123", []int{1}},
		{"header:etag", []int{2}},
		{"header:set-cookie", []int{1}},
		{"cookie:sid=abc", []int{1}},
		{"cookie:token=xyz", []int{1}},
		{"set-cookie:theme=dark", []int{1}}, // alias covers both Cookie directions
		{"cookie:beta", nil},
		{"header:missing", nil},
		// Free text now finds header values as well.
		{"alpha-123", []int{1}},
		{`"v2"`, []int{2}},
		// Structured keys constrain their own field only.
		{"header:alpha-123 host:web", nil},
		{"cookie:sid=abc header:beta", nil},
		{"cookie:sid header:x-trace", []int{1}},
	}
	for _, tc := range cases {
		if got := headerFilterIDs(tc.query); !sameIDs(got, tc.want) {
			t.Errorf("query %q = %v, want %v", tc.query, got, tc.want)
		}
	}
	for _, q := range []string{"header:x", "cookie:sid"} {
		if !ParseFilter(q).IsStructured() {
			t.Errorf("%q not recognised as structured", q)
		}
	}
}
