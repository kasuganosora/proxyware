package capture

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// exportedSession is a portable, human-readable form of a Record. Raw byte
// previews are written as hex strings rather than JSON's base64 default so
// the file can be diffed and pasted straight into a hex editor.
type exportedSession struct {
	ID          int      `json:"id"`
	Source      string   `json:"source"`
	StartedAt   string   `json:"started_at"`
	Method      string   `json:"method"`
	URL         string   `json:"url"`
	Host        string   `json:"host"`
	Path        string   `json:"path"`
	Scheme      string   `json:"scheme"`
	Status      string   `json:"status"`
	Reason      string   `json:"reason"`
	DurationMS  float64  `json:"duration_ms"`
	ReqSize     int      `json:"request_bytes"`
	RespSize    int      `json:"response_bytes"`
	Tunnel      bool     `json:"tunnel"`
	ReplayOf    int      `json:"replay_of,omitempty"`
	Error       string   `json:"error,omitempty"`
	ReqHeaders  []Header `json:"request_headers"`
	RespHeaders []Header `json:"response_headers"`
	ReqBody     string   `json:"request_body"`
	RespBody    string   `json:"response_body"`
	ReqHex      string   `json:"request_hex"`
	RespHex     string   `json:"response_hex"`
	// BodyTruncated is the legacy combined flag, kept for readers of older
	// files. The two per-side fields below preserve the exact state; pointers
	// distinguish "field absent (old file)" from an explicit false.
	BodyTruncated bool     `json:"body_preview_truncated"`
	ReqTrunc      *bool    `json:"request_body_preview_truncated,omitempty"`
	RespTrunc     *bool    `json:"response_body_preview_truncated,omitempty"`
	Proto         string   `json:"proto,omitempty"`
	MITM          bool     `json:"mitm,omitempty"`
	ClientAddr    string   `json:"client_addr,omitempty"`
	RuleHits      []string `json:"rule_hits,omitempty"`
	ScriptHits    []string `json:"script_hits,omitempty"`
	MockHit       string   `json:"mock_hit,omitempty"`
	Breakpoint    string   `json:"breakpoint,omitempty"`
	Tools         []string `json:"tools,omitempty"`
	Note          string   `json:"note,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Pinned        bool     `json:"pinned,omitempty"`
	Frames        []Frame  `json:"frames,omitempty"`
	BodyPath      string   `json:"body_path,omitempty"`
	Timing        *Timing  `json:"timing,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

const sessionTimeLayout = "2006-01-02T15:04:05.000Z07:00"

func toExported(r *Record) exportedSession {
	return exportedSession{
		ID:            r.ID,
		Source:        r.Source,
		StartedAt:     r.StartedAt.Format(sessionTimeLayout),
		Method:        r.Method,
		URL:           r.URL,
		Host:          r.Host,
		Path:          r.Path,
		Scheme:        r.Scheme,
		Status:        r.Status,
		Reason:        r.Reason,
		DurationMS:    float64(r.Duration.Microseconds()) / 1000,
		ReqSize:       r.ReqSize,
		RespSize:      r.RespSize,
		Tunnel:        r.Tunnel,
		ReplayOf:      r.ReplayOf,
		Error:         r.Err,
		ReqHeaders:    r.ReqHeaders,
		RespHeaders:   r.RespHeaders,
		ReqBody:       r.ReqBody,
		RespBody:      r.RespBody,
		ReqHex:        hex.EncodeToString(r.ReqRaw),
		RespHex:       hex.EncodeToString(r.RespRaw),
		BodyTruncated: r.ReqTrunc || r.RespTrunc,
		ReqTrunc:      boolPtr(r.ReqTrunc),
		RespTrunc:     boolPtr(r.RespTrunc),
		Proto:         r.Proto,
		MITM:          r.MITM,
		ClientAddr:    r.ClientAddr,
		RuleHits:      append([]string(nil), r.RuleHits...),
		ScriptHits:    append([]string(nil), r.ScriptHits...),
		MockHit:       r.MockHit,
		Breakpoint:    r.Breakpoint,
		Tools:         append([]string(nil), r.Tools...),
		Note:          r.Note,
		Tags:          append([]string(nil), r.Tags...),
		Pinned:        r.Pinned,
		Frames:        append([]Frame(nil), r.Frames...),
		BodyPath:      r.BodyPath,
		Timing:        r.Timing,
	}
}

// fileWriteMu serialises every writer in the process, including writers from
// different Store instances. Auto-save runs on proxy goroutines while a manual
// export/import runs on a GUI goroutine, and both may target the same path.
var fileWriteMu sync.Mutex

// atomicWriteFile replaces path in a single rename. A reader therefore sees
// either the complete old file or the complete new one, never a truncated
// JSON/HAR document, and two concurrent writers cannot interleave bytes.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	fileWriteMu.Lock()
	defer fileWriteMu.Unlock()
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func writeExported(path string, out []exportedSession) error {
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化会话失败: %w", err)
	}
	if err := atomicWriteFile(path, append(data, '\n'), 0644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return nil
}

// ExportJSON writes every captured session to path as indented JSON. It runs
// on a snapshot, so export cannot observe a half-written record.
func (s *Store) ExportJSON(path string) (int, error) {
	return s.ExportJSONIDs(path, nil)
}

// ExportJSONIDs writes the same round-trippable document as ExportJSON but
// restricted to a set of stable session IDs. Like ExportCurl, an empty ids
// slice means "everything"; unlike ExportCurl it keeps tunnels and their
// bodies, so a selected export can be imported back without losing data.
func (s *Store) ExportJSONIDs(path string, ids []int) (int, error) {
	records := s.Snapshot()
	want := make(map[int]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	out := make([]exportedSession, 0, len(records))
	for i := range records {
		r := &records[i]
		if r.Status == "..." || (len(want) > 0 && !want[r.ID]) {
			continue
		}
		out = append(out, toExported(r))
	}
	if err := writeExported(path, out); err != nil {
		return 0, err
	}
	return len(out), nil
}

// writeSnapshotLocked is used by auto-save. The caller must hold s.mu, so the
// file always reflects one consistent point in the store's history.
func (s *Store) writeSnapshotLocked(path string) error {
	out := make([]exportedSession, 0, len(s.records))
	for _, r := range s.records {
		// A "..." row is the placeholder inserted before the round trip
		// finishes. Persisting it would leave a permanently unfinished
		// session in the log if the process exits in that window; Add() is
		// followed by Complete(), which writes the finished record.
		if r.Status == "..." {
			continue
		}
		out = append(out, toExported(r))
	}
	return writeExported(path, out)
}
