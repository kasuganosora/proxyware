package capture

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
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

// spoolPathAllowed is the single definition of "a body file this proxy owns".
// BodyPath is exported in session JSON and can therefore be hand-edited to any
// absolute path; both deletion and reading must apply the exact same guard so
// a consumer can never reach outside the configured spool directory.
func spoolPathAllowed(dir, path string) bool {
	if dir == "" || path == "" {
		return false
	}
	if filepath.Clean(filepath.Dir(path)) != filepath.Clean(dir) {
		return false
	}
	name := filepath.Base(path)
	return strings.HasPrefix(name, "proxyware-body-") && strings.HasSuffix(name, ".bin")
}

// MaxSpoolBodyRead bounds how much a GUI inspector may pull into memory in one
// go. The proxy itself never buffers a full body; the on-demand reader is the
// only allocation of that size, so an explicit ceiling keeps it predictable.
const MaxSpoolBodyRead = 64 << 20

// ErrSpoolUnavailable is returned when a record has no readable spool file.
// GUI consumers should surface it as feedback rather than showing an empty
// inspector with no explanation.
var ErrSpoolUnavailable = errors.New("没有可读取的完整响应体文件")

// HasSpooledBody reports whether the record's full body can be read safely.
func (s *Store) HasSpooledBody(r *Record) bool {
	if r == nil {
		return false
	}
	s.mu.RLock()
	dir := s.spoolDir
	s.mu.RUnlock()
	return spoolPathAllowed(dir, r.BodyPath)
}

// SpooledBody returns the complete response body for a capped session. Unlike
// the old unguarded Record.ReadBodyFromSpool, it validates the path against
// the configured spool directory before touching the filesystem and bounds
// the read, so an imported session cannot make the GUI read arbitrary files.
func (s *Store) SpooledBody(r *Record) ([]byte, error) {
	if !s.HasSpooledBody(r) {
		return nil, ErrSpoolUnavailable
	}
	// Lstat (not Stat) so a same-named symlink planted inside the spool dir
	// cannot turn the guarded read into a read of an arbitrary file.
	li, err := os.Lstat(r.BodyPath)
	if err != nil {
		return nil, fmt.Errorf("读取完整响应体失败: %w", err)
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("读取完整响应体失败: %s 不是常规文件", r.BodyPath)
	}
	f, err := os.Open(r.BodyPath)
	if err != nil {
		return nil, fmt.Errorf("读取完整响应体失败: %w", err)
	}
	defer f.Close()
	// Stat the opened descriptor, not the path: the size check and the read
	// must describe the same file object.
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("读取完整响应体失败: %w", err)
	}
	if st.Size() > MaxSpoolBodyRead {
		return nil, fmt.Errorf("完整响应体 %d 字节超过查看上限 %d 字节，请直接打开落盘文件",
			st.Size(), MaxSpoolBodyRead)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSpoolBodyRead))
	if err != nil {
		return nil, fmt.Errorf("读取完整响应体失败: %w", err)
	}
	return b, nil
}
