package capture

import (
	"strings"
	"testing"
)

// Sessions covers every metadata dimension a debugging proxy's filter bar is
// expected to expose: MIME type, wire protocol, annotations and capture flags.
func filterParitySessions() []Record {
	return []Record{
		{ID: 1, Method: "GET", Host: "api.example.com", Path: "/json", Status: "200",
			Scheme: "http", Proto: "HTTP/1.1", Source: "proxy",
			RespHeaders: []Header{{Key: "Content-Type", Value: "application/json; charset=utf-8"}},
			Note:        "重点排查", Tags: []string{"重点", "retry"}},
		{ID: 2, Method: "GET", Host: "api.example.com", Path: "/html", Status: "200",
			Scheme: "https", Proto: "HTTP/2.0", Source: "proxy", MITM: true,
			RespHeaders: []Header{{Key: "Content-Type", Value: "text/html"}},
			Tags:        []string{"slow"}},
		{ID: 3, Method: "GET", Host: "tunnel.example.com", Path: "/", Status: "200",
			Scheme: "https", Proto: "HTTPS/CONNECT", Source: "proxy", Tunnel: true},
		{ID: 4, Method: "GET", Host: "ws.example.com", Path: "/socket", Status: "101",
			Scheme: "http", Proto: "WebSocket", Source: "proxy",
			ReqHeaders: []Header{{Key: "Content-Type", Value: "application/octet-stream"}}},
		{ID: 5, Method: "GET", Host: "api.example.com", Path: "/replay", Status: "500",
			Scheme: "http", Proto: "HTTP/1.1", Source: "replay", ReplayOf: 1,
			Note: "二次确认"},
	}
}

func filterParityIDs(query string) []int {
	var ids []int
	for _, r := range FilterRecords(filterParitySessions(), query) {
		ids = append(ids, r.ID)
	}
	return ids
}

func sameIDs(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFilterMetadataKeys(t *testing.T) {
	cases := []struct {
		query string
		want  []int
	}{
		{"type:json", []int{1}},
		{"mime:text/html", []int{2}},
		{"content-type:octet", []int{4}},
		{"protocol:h2", []int{2}},
		{"protocol:http/1.1", []int{1, 5}},
		{"protocol:ws", []int{4}},
		{"protocol:connect", []int{3}},
		// "proto" remains the transport-scheme alias for backwards compat.
		{"proto:https", []int{2, 3}},
		{"tag:重点", []int{1}},
		{"tag:slow", []int{2}},
		{"note:排查", []int{1}},
		{"flag:mitm", []int{2}},
		{"flag:tunnel", []int{3}},
		{"flag:replay", []int{5}},
		{"flag:h2", []int{2}},
		{"flag:websocket", []int{4}},
		{"flag:error", []int{5}},
		{"is:mitm", []int{2}},
		{"type:json protocol:h2", nil},
		{"tag:重点 note:排查", []int{1}},
		// A pasted URL must stay free text, not become a protocol constraint.
		{"http://x", nil},
		{"flag:unknown", nil},
	}
	for _, tc := range cases {
		if got := filterParityIDs(tc.query); !sameIDs(got, tc.want) {
			t.Errorf("%q => %v, want %v", tc.query, got, tc.want)
		}
	}
	if !ParseFilter("type:json").IsStructured() || !ParseFilter("tag:重点").IsStructured() ||
		!ParseFilter("flag:mitm").IsStructured() || ParseFilter("flag:unknown").IsStructured() {
		t.Error("IsStructured misclassified a metadata key")
	}
	if ParseFilter("flag:unknown").Text != "flag:unknown" {
		t.Error("an unknown flag was dropped from free text")
	}
}

func TestFilterTextIncludesAnnotationsAndMetadata(t *testing.T) {
	records := filterParitySessions()
	for _, tc := range []struct {
		id   int
		text string
	}{
		{1, "重点排查"}, {1, "retry"}, {1, "application/json"}, {1, "http/1.1"},
		{2, "http/2.0"}, {3, "https/connect"}, {4, "websocket"},
	} {
		if got := records[tc.id-1].FilterText(); !strings.Contains(got, strings.ToLower(tc.text)) {
			t.Errorf("session #%d free text misses %q: %q", tc.id, tc.text, got)
		}
	}
	// Free-text search uses the same haystack, so a tag is findable by typing.
	if got := filterParityIDs("重点排查"); !sameIDs(got, []int{1}) {
		t.Errorf("free-text annotation search => %v", got)
	}
}
