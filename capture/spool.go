package capture

import (
	"fmt"
	"io"
	"os"
)

// SetSpoolDir enables full-body capture for responses whose in-memory
// preview was capped. The complete bytes are teed to a file while they are
// streamed to the client, so no additional buffering is needed.
func (p *Proxy) SetSpoolDir(dir string) error {
	if dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("创建 body 落盘目录失败: %w", err)
		}
	}
	p.spoolMu.Lock()
	p.spoolDir = dir
	p.spoolMu.Unlock()
	if p.Store != nil {
		p.Store.SetSpoolDir(dir)
	}
	return nil
}

func (p *Proxy) SpoolDir() string {
	p.spoolMu.RLock()
	defer p.spoolMu.RUnlock()
	return p.spoolDir
}

// streamTo forwards a response body and, when the preview was truncated and
// spooling is enabled, keeps a byte-for-byte copy on disk for later hex
// inspection. The file is closed before finish() publishes BodyPath.
func (e *exchange) streamTo(w io.Writer, src io.Reader, p *Proxy) (int64, error) {
	dir := p.SpoolDir()
	if !e.trunc || dir == "" {
		return io.Copy(w, src)
	}
	f, err := os.CreateTemp(dir, "proxyware-body-*.bin")
	if err != nil {
		// A full disk must not break the proxied response.
		return io.Copy(w, src)
	}
	n, copyErr := io.Copy(io.MultiWriter(w, f), src)
	closeErr := f.Close()
	if copyErr == nil {
		copyErr = closeErr
	}
	if copyErr == nil {
		e.bodyPath = f.Name()
	}
	return n, copyErr
}

// ReadBodyFromSpool returns the full body bytes when a spool file exists.
func (r *Record) ReadBodyFromSpool() ([]byte, bool) {
	if r.BodyPath == "" {
		return nil, false
	}
	b, err := os.ReadFile(r.BodyPath)
	if err != nil {
		return nil, false
	}
	return b, true
}
