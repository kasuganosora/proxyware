package capture

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"strings"
)

// maxDecodedBytes bounds the decompressed preview. A malicious origin can
// reply with a tiny gzip bomb; the hex inspector still shows the original
// bytes, but the readable view must not allocate unbounded memory.
const maxDecodedBytes = 1 << 20

// BodyEncoding reads a Content-Encoding value from an ordered header list.
func BodyEncoding(headers []Header) string {
	var last string
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Key), "Content-Encoding") {
			last = strings.TrimSpace(h.Value)
		}
	}
	return last
}

// BodyContentType reads Content-Type from an ordered header list.
func BodyContentType(headers []Header) string {
	var last string
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Key), "Content-Type") {
			last = strings.TrimSpace(h.Value)
		}
	}
	return last
}

// DecodeBody produces a readable preview of raw bytes. The raw slice is never
// modified: HexView must still show exactly what crossed the wire. The second
// return value is the applied encoding ("", "gzip", "deflate", or
// "unsupported:<name>" when no decoder is available for it).
func DecodeBody(raw []byte, headers []Header) (string, string) {
	if len(raw) == 0 {
		return "", ""
	}
	enc := BodyEncoding(headers)
	if enc == "" || strings.EqualFold(enc, "identity") {
		return sanitizeBody(raw), ""
	}
	// Content-Encoding can be stacked ("gzip, br"); apply in reverse.
	names := strings.Split(enc, ",")
	for i := range names {
		names[i] = strings.ToLower(strings.TrimSpace(names[i]))
	}
	buf := append([]byte(nil), raw...)
	applied := ""
	for i := len(names) - 1; i >= 0; i-- {
		name := names[i]
		if name == "" || name == "identity" {
			continue
		}
		decoded, err := decodeOne(buf, name)
		if err != nil {
			// A truncated preview often cannot be decompressed. Showing the
			// compressed bytes as text is still more useful than an error.
			return sanitizeBody(raw), "unsupported:" + name
		}
		buf = decoded
		if applied == "" {
			applied = name
		} else {
			applied = name + "," + applied
		}
	}
	return sanitizeBody(buf), applied
}

func decodeOne(src []byte, name string) ([]byte, error) {
	var r io.ReadCloser
	var err error
	switch name {
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(src))
	case "deflate":
		// Servers disagree on whether "deflate" means zlib-wrapped or raw.
		r, err = zlib.NewReader(bytes.NewReader(src))
		if err != nil {
			raw := flate.NewReader(bytes.NewReader(src))
			r = raw
			err = nil
		}
	default:
		return nil, io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, maxDecodedBytes+1))
	// A capped preview usually ends mid-stream. Keep whatever decoded cleanly
	// instead of throwing away the only readable part of the response.
	if err != nil && len(data) == 0 {
		return nil, err
	}
	if len(data) > maxDecodedBytes {
		data = data[:maxDecodedBytes]
	}
	return data, nil
}

// IsJSONBody reports whether a text preview should be pretty-printed. The
// content type is a hint, not a requirement: plenty of origins forget it.
func IsJSONBody(text, contentType string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	if contentType != "" && !strings.Contains(strings.ToLower(contentType), "json") &&
		!strings.Contains(strings.ToLower(contentType), "javascript") &&
		!json.Valid([]byte(trimmed)) {
		return false
	}
	return json.Valid([]byte(trimmed))
}

// PrettyJSON indents a valid JSON document. Invalid input is returned as-is.
func PrettyJSON(text string) string {
	trimmed := strings.TrimSpace(text)
	if !json.Valid([]byte(trimmed)) {
		return text
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(trimmed), "", "  "); err != nil {
		return text
	}
	return out.String()
}

// DisplayBody builds the readable text for the inspector. It decompresses and
// pretty-prints a *copy* of the preview; ReqRaw/RespRaw stay verbatim so the
// hex view and replay still use the exact wire bytes.
func (r *Record) DisplayBody(request bool) (string, string) {
	var raw []byte
	var headers []Header
	if request {
		raw, headers = r.ReqRaw, r.ReqHeaders
	} else {
		raw, headers = r.RespRaw, r.RespHeaders
	}
	return displayBody(raw, headers)
}

// displayBody is shared by the capped preview and by a full body read back
// from a spool file, so both text paths decode and pretty-print identically.
func displayBody(raw []byte, headers []Header) (string, string) {
	text, enc := DecodeBody(raw, headers)
	if IsJSONBody(text, BodyContentType(headers)) {
		text = PrettyJSON(text)
	}
	return text, enc
}

// BodyEncodingLabel describes how the readable view was produced.
func (r *Record) BodyEncodingLabel(request bool) string {
	var headers []Header
	if request {
		headers = r.ReqHeaders
	} else {
		headers = r.RespHeaders
	}
	_, enc := DecodeBody(r.RawBody(request), headers)
	return encodingLabel(enc)
}

// BodyEncodingLabelWith describes readable text rendered from explicitly
// supplied full bytes (a spool read) rather than from the capped preview.
// A truncated preview of a stacked encoding can be undecodable while the
// complete stream is not; labelling the full view from the preview would
// claim "未解码" next to successfully decoded text.
func (r *Record) BodyEncodingLabelWith(raw []byte, request bool) string {
	var headers []Header
	if request {
		headers = r.ReqHeaders
	} else {
		headers = r.RespHeaders
	}
	_, enc := displayBody(raw, headers)
	return encodingLabel(enc)
}

func encodingLabel(enc string) string {
	if enc == "" {
		return ""
	}
	if strings.HasPrefix(enc, "unsupported:") {
		return "编码 " + strings.TrimPrefix(enc, "unsupported:") + " 未解码"
	}
	return "已解码 " + enc
}
