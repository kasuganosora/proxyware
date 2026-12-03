package capture

import (
	"strings"
	"testing"
	"time"
)

func rangeRecords() []Record {
	return []Record{
		{ID: 1, Method: "GET", Host: "api.example.com", Path: "/fast", Status: "200",
			Duration: 8 * time.Millisecond, RespSize: 200},
		{ID: 2, Method: "GET", Host: "api.example.com", Path: "/slow", Status: "200",
			Duration: 420 * time.Millisecond, RespSize: 4 * 1024},
		{ID: 3, Method: "POST", Host: "cdn.example.com", Path: "/large", Status: "404",
			Duration: 1200 * time.Millisecond, RespSize: 2 * 1024 * 1024},
		{ID: 4, Method: "GET", Host: "img.example.com", Path: "/pending", Status: "...",
			Duration: 0, RespSize: 0},
	}
}

func TestParseFilterDurationRange(t *testing.T) {
	cases := []struct {
		query string
		min   time.Duration
		max   time.Duration
	}{
		{"duration:10-500", 10 * time.Millisecond, 500 * time.Millisecond},
		{"latency:>250", 250 * time.Millisecond, 0},
		{"time:<1s", 0, time.Second},
		{"duration:20", 20 * time.Millisecond, 0},
		{"duration:0.5s-2s", 500 * time.Millisecond, 2 * time.Second},
	}
	for _, tc := range cases {
		f := ParseFilter(tc.query)
		if f.MinDuration != tc.min || f.MaxDuration != tc.max {
			t.Errorf("%q: bounds = (%v, %v), want (%v, %v)",
				tc.query, f.MinDuration, f.MaxDuration, tc.min, tc.max)
		}
		if !f.IsStructured() {
			t.Errorf("%q: a range constraint must count as structured", tc.query)
		}
		if f.Text != "" {
			t.Errorf("%q: a valid range token leaked into free text: %q", tc.query, f.Text)
		}
	}
}

func TestParseFilterSizeRange(t *testing.T) {
	cases := []struct {
		query string
		min   int
		max   int
	}{
		{"size:1k-10k", 1024, 10 * 1024},
		{"bytes:>2kb", 2 * 1024, 0},
		{"size:<1m", 0, 1024 * 1024},
		{"size:512", 512, 0},
		{"size:1mb-3mb", 1024 * 1024, 3 * 1024 * 1024},
	}
	for _, tc := range cases {
		f := ParseFilter(tc.query)
		if f.MinSize != tc.min || f.MaxSize != tc.max {
			t.Errorf("%q: bounds = (%d, %d), want (%d, %d)",
				tc.query, f.MinSize, f.MaxSize, tc.min, tc.max)
		}
		if f.Text != "" {
			t.Errorf("%q: a valid range token leaked into free text: %q", tc.query, f.Text)
		}
	}
}

func TestParseFilterInvalidRangeStaysFreeText(t *testing.T) {
	for _, q := range []string{"duration:abc", "size:1q", "duration:-5", "size:>"} {
		f := ParseFilter(q)
		if f.MinDuration != 0 || f.MaxDuration != 0 || f.MinSize != 0 || f.MaxSize != 0 {
			t.Errorf("%q: an invalid token must not create a bound: %+v", q, f)
		}
		if !strings.Contains(f.Text, strings.ToLower(q)) {
			t.Errorf("%q: unknown operator should stay in free text, got %q", q, f.Text)
		}
	}
	if ParseFilter("hello").IsStructured() {
		t.Error("a plain free-text query must not be structured")
	}
	// An empty query keeps every bound inert, including for pending records.
	recs := rangeRecords()
	if !ParseFilter("").Match(&recs[3]) {
		t.Error("zero bounds must not filter out a pending session with no size/duration")
	}
}

func TestFilterRangeMatch(t *testing.T) {
	recs := rangeRecords()
	ids := func(f Filter) []int {
		var out []int
		for i := range recs {
			if f.Match(&recs[i]) {
				out = append(out, recs[i].ID)
			}
		}
		return out
	}

	// A pending session has no duration/size yet, so a lower bound excludes
	// it just like any other record outside the requested window.
	f := ParseFilter("duration:5-500")
	if got := ids(f); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Errorf("duration:5-500 matched %v, want [1 2]", got)
	}

	f = ParseFilter("size:1k-10k")
	if got := ids(f); len(got) != 1 || got[0] != 2 {
		t.Errorf("size:1k-10k matched %v, want [2]", got)
	}

	// Ranges are AND'ed with every other constraint, never OR'ed.
	f = ParseFilter("duration:5-500 host:api size:>1k")
	if got := ids(f); len(got) != 1 || got[0] != 2 {
		t.Errorf("combined query matched %v, want [2]", got)
	}

	// Host-supplied bounds (slider positions) go through the same Match path.
	f = ParseFilter("method:GET")
	f.MinDuration = 10 * time.Millisecond
	f.MaxSize = 1024 * 1024
	if got := ids(f); len(got) != 1 || got[0] != 2 {
		t.Errorf("programmatic bounds matched %v, want [2]", got)
	}
}

func TestFilterRecordsRange(t *testing.T) {
	recs := rangeRecords()
	got := FilterRecords(recs, "duration:<1s size:<1m")
	if len(got) != 3 {
		t.Fatalf("FilterRecords returned %d rows, want 3: %+v", len(got), got)
	}
	if got[0].ID != 1 || got[2].ID != 4 {
		t.Errorf("snapshot order changed: %d, %d", got[0].ID, got[2].ID)
	}
	if len(FilterRecords(recs, "size:>100m")) != 0 {
		t.Error("an impossible size bound must return no rows")
	}
}
