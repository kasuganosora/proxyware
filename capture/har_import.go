package capture

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ParseHAR reads a HAR 1.2 file into Records without touching the store. A
// malformed entry is rejected up front so a broken import can never wipe the
// live session list (the same guarantee ImportJSON provides).
func ParseHAR(path string) ([]*Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 HAR 文件失败: %w", err)
	}
	var log harLog
	if err := json.Unmarshal(data, &log); err != nil {
		return nil, fmt.Errorf("解析 HAR 文件失败: %w", err)
	}
	if log.Log.Version != "" && !strings.HasPrefix(log.Log.Version, "1.") {
		return nil, fmt.Errorf("不支持的 HAR 版本 %q", log.Log.Version)
	}
	out := make([]*Record, 0, len(log.Log.Entries))
	for i := range log.Log.Entries {
		e := &log.Log.Entries[i]
		rawURL := e.Request.URL
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条请求的 URL 无效: %w", i+1, err)
		}
		started, err := time.Parse(time.RFC3339Nano, e.StartedDateTime)
		if err != nil {
			started = time.Time{}
		}
		reqRaw, err := harContentBytes(e.Request.Content, e.Request.PostData)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条请求体无效: %w", i+1, err)
		}
		respRaw, err := harContentBytes(e.Response.Content, nil)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条响应体无效: %w", i+1, err)
		}
		// HAR files come from other tools and can carry multi-megabyte bodies.
		// Keep the same capped preview as captured sessions while preserving
		// the full size reported by the HAR entry.
		reqTrunc := len(reqRaw) > MaxBodyBytes
		respTrunc := len(respRaw) > MaxBodyBytes
		reqPreview := previewBytes(reqRaw, reqTrunc, MaxBodyBytes)
		respPreview := previewBytes(respRaw, respTrunc, MaxBodyBytes)
		status := strconv.Itoa(e.Response.Status)
		if e.Response.Status == 0 {
			status = "000"
		}
		proto := e.Request.HTTPVersion
		if proto == "" {
			proto = "HTTP/1.1"
		}
		scheme := parsed.Scheme
		if scheme == "" {
			scheme = "http"
		}
		pathOnly := parsed.RequestURI()
		if pathOnly == "" {
			pathOnly = "/"
		}
		rec := &Record{
			Method:      e.Request.Method,
			URL:         rawURL,
			Host:        parsed.Host,
			Path:        pathOnly,
			Scheme:      scheme,
			Proto:       proto,
			Status:      status,
			Reason:      e.Response.StatusText,
			StartedAt:   started,
			Duration:    time.Duration(e.Time * float64(time.Millisecond)),
			ReqHeaders:  fromHARHeaders(e.Request.Headers),
			RespHeaders: fromHARHeaders(e.Response.Headers),
			ReqRaw:      append([]byte(nil), reqPreview...),
			RespRaw:     append([]byte(nil), respPreview...),
			ReqBody:     sanitizeBody(reqPreview),
			RespBody:    sanitizeBody(respPreview),
			ReqTrunc:    reqTrunc,
			RespTrunc:   respTrunc,
			ReqSize:     e.Request.BodySize,
			RespSize:    e.Response.BodySize,
			Source:      "har-import",
			Pinned:      e.Pinned,
			Timing:      timingFromHAR(e.Timings),
		}
		if rec.ReqSize < len(reqRaw) {
			rec.ReqSize = len(reqRaw)
		}
		if rec.RespSize < len(respRaw) {
			rec.RespSize = len(respRaw)
		}
		out = append(out, rec)
	}
	return out, nil
}

// timingFromHAR reads back the phase breakdown written by harTimingFor, so a
// HAR round-trip keeps the Timeline instead of collapsing it into "wait".
func timingFromHAR(h harTimings) *Timing {
	t := &Timing{
		DNS: h.DNS, Connect: h.Connect, TLS: h.SSL,
		Send: h.Send, Wait: h.Wait, Receive: h.Receive,
	}
	if !t.Measured() {
		return nil
	}
	return t
}

func harContentBytes(c harContent, post *harPostData) ([]byte, error) {
	if post != nil {
		if post.Encoding != "" && !strings.EqualFold(post.Encoding, "identity") {
			return base64.StdEncoding.DecodeString(post.Text)
		}
		if post.Text != "" {
			return []byte(post.Text), nil
		}
		// urlencoded forms are exported as params by some tools.
		if len(post.Params) > 0 {
			parts := make([]string, 0, len(post.Params))
			for _, p := range post.Params {
				parts = append(parts, url.QueryEscape(p.Name)+"="+url.QueryEscape(p.Value))
			}
			return []byte(strings.Join(parts, "&")), nil
		}
	}
	if c.Text == "" {
		return nil, nil
	}
	if strings.EqualFold(c.Encoding, "base64") {
		return base64.StdEncoding.DecodeString(c.Text)
	}
	return []byte(c.Text), nil
}

func fromHARHeaders(hs []harHeader) []Header {
	out := make([]Header, 0, len(hs))
	for _, h := range hs {
		out = append(out, Header{Key: h.Name, Value: h.Value})
	}
	return out
}

// ImportHAR appends HAR sessions with fresh IDs.
func (s *Store) ImportHAR(path string) (int, error) {
	records, err := ParseHAR(path)
	if err != nil {
		return 0, err
	}
	return s.addBatch(records), nil
}

// RestoreHAR replaces the session list with a HAR file. IDs are reassigned
// sequentially so references in the inspector stay stable.
func (s *Store) RestoreHAR(path string) (int, error) {
	records, err := ParseHAR(path)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	replaced := make([]*Record, 0, len(records))
	for _, r := range records {
		s.nextID++
		r.ID = s.nextID
		replaced = append(replaced, detachRecord(r))
	}
	s.discardRecordsLocked(s.records)
	s.records = replaced
	s.trimLocked()
	s.signal()
	return len(replaced), nil
}
