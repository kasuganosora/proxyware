package capture

import "testing"

// The provenance dimensions were already searchable through FilterText, but a
// bare word could not distinguish "this client" from "this rule" when another
// field happened to contain the same word. These keys match the exact field.
func filterProvenanceSessions() []Record {
	return []Record{
		{ID: 1, Method: "GET", Host: "api.example.com", Status: "200",
			ClientAddr: "127.0.0.1:52001", RuleHits: []string{"map-api"},
			Breakpoint: "bp-request", Tools: []string{ToolNoCaching},
			Note: "map-api client 127.0.0.1"},
		{ID: 2, Method: "GET", Host: "api.example.com", Status: "200",
			ClientAddr: "192.168.1.9:52002", RuleHits: []string{"block-ads"},
			Breakpoint: "bp-response", Tools: []string{ToolNoCaching, ToolBlockCookies}},
		{ID: 3, Method: "GET", Host: "other.example.com", Status: "200"},
	}
}

func provenanceIDs(query string) []int {
	var ids []int
	for _, r := range FilterRecords(filterProvenanceSessions(), query) {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestFilterProvenanceKeys(t *testing.T) {
	cases := []struct {
		query string
		want  []int
	}{
		{"client:127.0.0.1", []int{1}},
		{"from:192.168.1.9", []int{2}},
		{"client:5200", []int{1, 2}},
		{"rule:map-api", []int{1}},
		{"rule-hit:block", []int{2}},
		{"breakpoint:request", []int{1}},
		{"bp:response", []int{2}},
		{"tool:" + ToolNoCaching, []int{1, 2}},
		{"tool:cookie", []int{2}},
		{"tool:nocaching", []int{1, 2}},
		{"tool:block-cookies", []int{2}},
		// AND semantics across dimensions, not a loose free-text hit.
		{"client:127.0.0.1 rule:block", nil},
		{"tool:cookie bp:request", nil},
		{"tool:cookie bp:response", []int{2}},
		// Note contains "map-api client 127.0.0.1" but is not the client
		// field; client: must not fall back to free-text matching.
		{"client:map-api", nil},
		{"rule:127.0.0.1", nil},
		{"client:nope", nil},
	}
	for _, tc := range cases {
		if got := provenanceIDs(tc.query); !sameIDs(got, tc.want) {
			t.Errorf("query %q = %v, want %v", tc.query, got, tc.want)
		}
	}
}

// A request composed from scratch travels through ReplayCustom like a
// replay, but has no source ID; flag:compose isolates exactly those sessions.
func TestComposeFlagIsolatesNewRequests(t *testing.T) {
	composed := Record{ID: 1, Source: "replay", ReplayOf: 0}
	replayed := Record{ID: 2, Source: "replay", ReplayOf: 1}
	captured := Record{ID: 3, Source: "proxy"}
	for _, q := range []string{"flag:compose", "is:compose"} {
		f := ParseFilter(q)
		if !f.Match(&composed) || f.Match(&replayed) || f.Match(&captured) {
			t.Errorf("%q did not isolate the composed session", q)
		}
	}
	if !ParseFilter("flag:replay").Match(&composed) {
		t.Error("a composed request should still be a replay")
	}
}

func TestProvenanceKeysAreStructured(t *testing.T) {
	for _, q := range []string{"client:127", "rule:x", "bp:y", "tool:cookie"} {
		if !ParseFilter(q).IsStructured() {
			t.Errorf("%q was not recognised as a structured query", q)
		}
	}
	if ParseFilter("client map-api").IsStructured() {
		t.Error("free text should not become a structured query")
	}
}
