package capture

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCSVCellNeutralisesFormulas(t *testing.T) {
	cases := []struct{ in, want string }{
		{"=HYPERLINK(\"http://evil\")", "'=HYPERLINK(\"http://evil\")"},
		{"+1+1", "'+1+1"},
		{"-2+3", "'-2+3"},
		{"@SUM(A1:A9)", "'@SUM(A1:A9)"},
		{"  =cmd|' /C calc'!A0", "'  =cmd|' /C calc'!A0"},
		{"\t=1", "'\t=1"},
		{"/api/users", "/api/users"},
		{"GET", "GET"},
		{"正常备注", "正常备注"},
		{"", ""},
	}
	for _, c := range cases {
		if got := csvCell(c.in); got != c.want {
			t.Errorf("csvCell(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Captured URLs, notes and tags are untrusted input. Opening the CSV in a
// spreadsheet must never evaluate them as formulas.
func TestExportCSVNeutralisesCapturedText(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.csv")
	s := NewStore()
	s.Add(&Record{
		Method: "=IMPORTDATA(\"http://evil/x\")", Host: "+evil.example",
		Path: "-2+3", Status: "200", Reason: "@OK", Source: "=proxy",
		RuleHits: []string{"=rule"}, Note: "@SUM(A1)", Tags: []string{"+tag"},
		ReqSize: 10, RespSize: 20,
	})
	s.Add(&Record{
		Method: "GET", Host: "api.example.com", Path: "/v1/users",
		Status: "200", Source: "proxy",
	})
	if n, err := s.ExportCSV(path); n != 2 || err != nil {
		t.Fatalf("ExportCSV n=%d err=%v", n, err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want header + 2 sessions", len(rows))
	}
	if rows[0][0] != "id" || rows[0][15] != "tags" {
		t.Errorf("header changed: %v", rows[0])
	}
	hostile, normal := rows[1], rows[2]
	wantPrefix := []int{1, 2, 3, 5, 10, 13, 14, 15}
	for _, i := range wantPrefix {
		if !strings.HasPrefix(hostile[i], "'") {
			t.Errorf("column %d (%q) was not neutralised: %q", i, rows[0][i], hostile[i])
		}
	}
	if hostile[1] != "'=IMPORTDATA(\"http://evil/x\")" || hostile[2] != "'+evil.example" ||
		hostile[3] != "'-2+3" || hostile[14] != "'@SUM(A1)" {
		t.Errorf("escaping changed the content: %v", hostile)
	}
	if normal[1] != "GET" || normal[2] != "api.example.com" || normal[3] != "/v1/users" {
		t.Errorf("normal row was altered: %v", normal)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("export left temp files behind: %v", entries)
	}
}

// A failed rename must not truncate an existing report or leave a temp file.
func TestExportCSVFailedWriteLeavesReportIntact(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.csv")
	if err := os.WriteFile(path, []byte("previous report\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.Add(&Record{Method: "GET", Status: "200"})
	if _, err := s.ExportCSV(filepath.Join(dir, "not-a-file")); err != nil {
		t.Fatalf("writing a new report should still work: %v", err)
	}
	// A directory as the target makes the final rename fail.
	if _, err := s.ExportCSV(dir); err == nil {
		t.Fatal("expected an error when the target is a directory")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "previous report\n" {
		t.Errorf("previous report changed: %q err=%v", data, err)
	}
	// atomicWriteFile stages the temp file in the parent directory, so that is
	// where a failed rename could leave debris.
	parent, _ := os.ReadDir(filepath.Dir(dir))
	prefix := "." + filepath.Base(dir) + ".tmp-"
	for _, e := range parent {
		if strings.HasPrefix(e.Name(), prefix) {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

// A successful export must replace the file rather than truncate it in place:
// another process reading the report sees either the complete old or the
// complete new content, never a half-written CSV.
func TestExportCSVReplacesFileAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.csv")
	s := NewStore()
	s.Add(&Record{Method: "GET", Status: "200"})
	if _, err := s.ExportCSV(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Add(&Record{Method: "POST", Status: "201"})
	if _, err := s.ExportCSV(path); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("export truncated the live report in place instead of renaming a temp file")
	}
	rows, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(rows), "POST") {
		t.Errorf("replaced report is incomplete: %q err=%v", rows, err)
	}
}
