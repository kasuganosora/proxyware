package capture

import "sync"

// Store is the thread-safe session repository. Proxy goroutines only ever
// touch the store; the UI reads a snapshot from the main thread and never
// holds a pointer into this slice while rendering.
type Store struct {
	mu      sync.RWMutex
	records []*Record
	nextID  int
	changed chan struct{}

	// maxSessions = 0 means unlimited. autoSave is written on every change
	// while the store lock is held, so a crash cannot leave a half-written
	// session list behind on the GUI side.
	maxSessions int
	autoSave    string
}

// NewStore creates an empty store with a coalescing change signal.
func NewStore() *Store {
	return &Store{changed: make(chan struct{}, 1)}
}

// Changed yields at most one pending notification, regardless of how many
// requests arrived between two frames.
func (s *Store) Changed() <-chan struct{} { return s.changed }

// signal must only be called with s.mu held.
func (s *Store) signal() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
	if s.autoSave != "" {
		// A failed auto-save is deliberately not reported to the caller:
		// capturing traffic must never fail because a disk became read-only.
		_ = s.writeSnapshotLocked(s.autoSave)
	}
}

// SetMaxSessions caps the retained session count; older sessions are evicted
// on the next Add. Zero disables the cap.
func (s *Store) SetMaxSessions(n int) {
	s.mu.Lock()
	if n < 0 {
		n = 0
	}
	s.maxSessions = n
	if n > 0 && len(s.records) > n {
		s.records = append([]*Record(nil), s.records[len(s.records)-n:]...)
	}
	s.signal()
	s.mu.Unlock()
}

// MaxSessions returns the current cap (0 = unlimited).
func (s *Store) MaxSessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.maxSessions
}

// EnableAutoSave persists the session list after every change and writes the
// current snapshot immediately.
func (s *Store) EnableAutoSave(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.autoSave = path
	if path == "" {
		return nil
	}
	return s.writeSnapshotLocked(path)
}

// DisableAutoSave stops persisting changes without deleting the file.
func (s *Store) DisableAutoSave() {
	s.mu.Lock()
	s.autoSave = ""
	s.mu.Unlock()
}

// AutoSavePath returns the active persistence path, or "".
func (s *Store) AutoSavePath() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.autoSave
}

// Add inserts a pending record and returns its assigned ID.
func (s *Store) Add(r *Record) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	r.ID = s.nextID
	s.records = append(s.records, detachRecord(r))
	s.trimLocked()
	s.signal()
	return r.ID
}

// addBatch inserts imported sessions with one change signal instead of one
// file write per record.
func (s *Store) addBatch(records []*Record) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range records {
		s.nextID++
		r.ID = s.nextID
		s.records = append(s.records, detachRecord(r))
	}
	s.trimLocked()
	s.signal()
	return len(records)
}

func (s *Store) trimLocked() {
	if s.maxSessions > 0 && len(s.records) > s.maxSessions {
		s.records = append([]*Record(nil), s.records[len(s.records)-s.maxSessions:]...)
	}
}

// detachRecord owns every slice it stores, so a proxy goroutine and the GUI
// can never share mutable memory.
func detachRecord(r *Record) *Record {
	c := *r
	c.ReqHeaders = append([]Header(nil), r.ReqHeaders...)
	c.RespHeaders = append([]Header(nil), r.RespHeaders...)
	c.ReqRaw = append([]byte(nil), r.ReqRaw...)
	c.RespRaw = append([]byte(nil), r.RespRaw...)
	return &c
}

// Complete applies a mutation to an existing record. fn runs under the store
// lock, so it must not call back into the store.
func (s *Store) Complete(id int, fn func(*Record)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ID == id {
			fn(r)
			s.signal()
			return
		}
	}
}

// Snapshot returns a detached copy safe for the UI to keep across frames.
func (s *Store) Snapshot() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		c := *r
		c.ReqHeaders = append([]Header(nil), r.ReqHeaders...)
		c.RespHeaders = append([]Header(nil), r.RespHeaders...)
		c.ReqRaw = append([]byte(nil), r.ReqRaw...)
		c.RespRaw = append([]byte(nil), r.RespRaw...)
		out = append(out, c)
	}
	return out
}

// Get returns one record by ID.
func (s *Store) Get(id int) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.records {
		if r.ID == id {
			c := *r
			c.ReqHeaders = append([]Header(nil), r.ReqHeaders...)
			c.RespHeaders = append([]Header(nil), r.RespHeaders...)
			c.ReqRaw = append([]byte(nil), r.ReqRaw...)
			c.RespRaw = append([]byte(nil), r.RespRaw...)
			return c, true
		}
	}
	return Record{}, false
}

// Clear drops every session.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = nil
	s.signal()
}

// Len returns the number of stored sessions.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}
