package capture

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A replay must send the whole body to the origin but keep only the same
// capped preview a captured request keeps. Storing all bytes while marking
// ReqTrunc=true made the hex inspector, exports and size label disagree.
func TestReplayBodyPreviewRespectsCap(t *testing.T) {
	p, store := newLoopbackProxy(t)
	var seen []byte
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	for _, size := range []int{17, MaxBodyBytes, MaxBodyBytes*2 + 137} {
		body := bytes.Repeat([]byte("R"), size)
		id, err := p.ReplayCustom(ReplaySpec{Method: "POST", URL: origin.URL + "/echo", Body: body})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(seen, body) {
			t.Errorf("size %d: origin got %d bytes, want the full body", size, len(seen))
		}
		rec, ok := store.Get(id)
		if !ok {
			t.Fatalf("size %d: replay session missing", size)
		}
		trunc := size > MaxBodyBytes
		wantLen := size
		if trunc {
			wantLen = MaxBodyBytes
		}
		if rec.ReqTrunc != trunc || rec.ReqSize != size {
			t.Errorf("size %d: trunc=%v size=%d, want %v / %d", size, rec.ReqTrunc, rec.ReqSize, trunc, size)
		}
		if len(rec.ReqRaw) != wantLen || !bytes.Equal(rec.ReqRaw, body[:wantLen]) {
			t.Errorf("size %d: ReqRaw has %d bytes, want the %d-byte prefix", size, len(rec.ReqRaw), wantLen)
		}
		if len(rec.ReqBody) != wantLen {
			t.Errorf("size %d: ReqBody has %d bytes, want %d", size, len(rec.ReqBody), wantLen)
		}
	}
}
