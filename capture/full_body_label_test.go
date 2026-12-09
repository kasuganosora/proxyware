package capture

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

// The encoding label must describe the bytes actually rendered. A capped
// preview can be an undecodable fragment (or come from a hand-edited import)
// while the spooled full body is a valid gzip stream; labelling the full view
// from the preview would print "未解码" next to successfully decoded text.
func TestFullBodyEncodingLabelUsesFullBytes(t *testing.T) {
	plain := append(bytes.Repeat([]byte("payload "), 3000), []byte("FINAL-TAIL")...)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	full := buf.Bytes()
	r := &Record{
		RespHeaders: []Header{{Key: "Content-Encoding", Value: "gzip"}},
		RespRaw:     []byte("not-a-gzip-stream"),
		RespTrunc:   true,
	}
	if got := r.BodyEncodingLabel(false); !strings.Contains(got, "未解码") {
		t.Fatalf("broken preview should be labelled undecodable, got %q", got)
	}
	if got := r.BodyEncodingLabelWith(full, false); got != "已解码 gzip" {
		t.Fatalf("full body label = %q, want 已解码 gzip", got)
	}
	text := r.ResponseTextWithBody(full)
	if !strings.Contains(text, "已解码 gzip") || strings.Contains(text, "未解码") {
		t.Fatalf("full view has a stale encoding label: %q", shortenForTest(text))
	}
	if !strings.Contains(text, "FINAL-TAIL") {
		t.Fatal("full view did not render the decoded tail")
	}
	if strings.Contains(text, "[truncated") {
		t.Fatal("full view still shows the truncation marker")
	}
	// The broken preview falls back to the stored text (empty here), so the
	// preview path must not claim it decoded the full gzip stream either.
	if strings.Contains(r.ResponseText(), "FINAL-TAIL") {
		t.Fatal("preview path somehow rendered the full body")
	}
}

func shortenForTest(s string) string {
	if len(s) > 160 {
		return s[:160]
	}
	return s
}
