package capture

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// parseImportJSON reads and fully validates a session file without touching
// the store. Both ImportJSON and Restore call it first, so a malformed file
// can never wipe the live session list.
func parseImportJSON(path string) ([]*Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	var parsed []exportedSession
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("解析会话文件失败: %w", err)
	}
	records := make([]*Record, 0, len(parsed))
	for i := range parsed {
		e := &parsed[i]
		reqRaw, err := hex.DecodeString(e.ReqHex)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条请求的 hex 无效: %w", i+1, err)
		}
		respRaw, err := hex.DecodeString(e.RespHex)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条响应的 hex 无效: %w", i+1, err)
		}
		started, err := time.Parse(sessionTimeLayout, e.StartedAt)
		if err != nil {
			// Older exports may carry an RFC3339 timestamp without millis.
			started, err = time.Parse(time.RFC3339, e.StartedAt)
			if err != nil {
				started = time.Time{}
			}
		}
		source := e.Source
		if source == "" {
			source = "import"
		}
		// Exports already contain capped previews, but a hand-edited or older
		// file may not. Enforce the cap here too so importing cannot bypass the
		// in-memory limit that captured sessions obey.
		// Prefer the per-side flags written by current exports; fall back to
		// the legacy combined flag for older files, then to the actual bytes.
		reqTrunc, respTrunc := e.BodyTruncated, e.BodyTruncated
		if e.ReqTrunc != nil {
			reqTrunc = *e.ReqTrunc
		}
		if e.RespTrunc != nil {
			respTrunc = *e.RespTrunc
		}
		reqTrunc = reqTrunc || len(reqRaw) > MaxBodyBytes
		respTrunc = respTrunc || len(respRaw) > MaxBodyBytes
		reqPreview := previewBytes(reqRaw, reqTrunc, MaxBodyBytes)
		respPreview := previewBytes(respRaw, respTrunc, MaxBodyBytes)
		reqBody, respBody := e.ReqBody, e.RespBody
		if rs := []rune(reqBody); len(rs) > MaxBodyBytes {
			reqBody = string(rs[:MaxBodyBytes])
		}
		if rs := []rune(respBody); len(rs) > MaxBodyBytes {
			respBody = string(rs[:MaxBodyBytes])
		}
		records = append(records, &Record{
			ID:          e.ID,
			Method:      e.Method,
			URL:         e.URL,
			Host:        e.Host,
			Path:        e.Path,
			Scheme:      e.Scheme,
			Status:      e.Status,
			Reason:      e.Reason,
			Duration:    time.Duration(e.DurationMS * float64(time.Millisecond)),
			ReqSize:     e.ReqSize,
			RespSize:    e.RespSize,
			Tunnel:      e.Tunnel,
			ReplayOf:    e.ReplayOf,
			Err:         e.Error,
			ReqHeaders:  append([]Header(nil), e.ReqHeaders...),
			RespHeaders: append([]Header(nil), e.RespHeaders...),
			ReqBody:     reqBody,
			RespBody:    respBody,
			ReqRaw:      append([]byte(nil), reqPreview...),
			RespRaw:     append([]byte(nil), respPreview...),
			ReqTrunc:    reqTrunc,
			RespTrunc:   respTrunc,
			Source:      source,
			StartedAt:   started,
			Proto:       e.Proto,
			MITM:        e.MITM,
			ClientAddr:  e.ClientAddr,
			RuleHits:    append([]string(nil), e.RuleHits...),
			ScriptHits:  append([]string(nil), e.ScriptHits...),
			MockHit:     e.MockHit,
			Breakpoint:  e.Breakpoint,
			Tools:       append([]string(nil), e.Tools...),
			Note:        e.Note,
			Tags:        append([]string(nil), e.Tags...),
			Pinned:      e.Pinned,
			Frames:      append([]Frame(nil), e.Frames...),
			BodyPath:    e.BodyPath,
			Timing:      e.Timing,
		})
	}
	return records, nil
}

// ImportJSON reads sessions written by ExportJSON (or auto-save). Imported
// records get fresh IDs so they cannot collide with live capture sessions;
// their provenance is kept in Source, which is tagged when it is missing.
func (s *Store) ImportJSON(path string) (int, error) {
	records, err := parseImportJSON(path)
	if err != nil {
		return 0, err
	}
	return s.addBatch(records), nil
}

// Restore replaces the session list with a saved one. Unlike the old
// Clear()+ImportJSON sequence it parses the file first: an unreadable or
// malformed file leaves the live sessions intact. Exported IDs are preserved
// so #N references in the inspector keep pointing at the same request.
func (s *Store) Restore(path string) (int, error) {
	records, err := parseImportJSON(path)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	replaced := make([]*Record, 0, len(records))
	used := make(map[int]bool, len(records))
	for _, r := range records {
		if r.ID > 0 && !used[r.ID] {
			used[r.ID] = true
		} else {
			r.ID = 0
		}
		replaced = append(replaced, detachRecord(r))
	}
	maxID := s.nextID
	for _, r := range replaced {
		if r.ID == 0 {
			s.nextID++
			r.ID = s.nextID
		}
		if r.ID > maxID {
			maxID = r.ID
		}
	}
	if maxID > s.nextID {
		s.nextID = maxID
	}
	// Replacing the list is an eviction of every old record. Without this,
	// their spooled full bodies stay on disk forever (Delete/Clear/trim all
	// go through discardRecordsLocked).
	s.discardRecordsLocked(s.records)
	s.records = replaced
	s.trimLocked()
	s.signal()
	return len(replaced), nil
}
