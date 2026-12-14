package capture

import (
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// autoSaveDebounce coalesces high-frequency capture updates into one disk
// write. Writing the whole snapshot on every frame made a busy proxy spend
// most of its time serialising JSON.
const autoSaveDebounce = 200 * time.Millisecond

// Store is the thread-safe session repository. Proxy goroutines only ever
// touch the store; the UI reads a snapshot from the main thread and never
// holds a pointer into this slice while rendering.
type Store struct {
	mu      sync.RWMutex
	records []*Record
	nextID  int
	changed chan struct{}

	// maxSessions = 0 means unlimited. autoSave is the path of the debounced
	// snapshot; writes happen under s.mu so the file always reflects one
	// consistent point in the store's history.
	maxSessions int
	autoSave    string
	// spoolDir is the directory this proxy writes full bodies into. Evicting a
	// session must also remove its spool file; imported sessions may carry a
	// BodyPath pointing anywhere, so only files inside this exact directory
	// with our own temp-file pattern are ever deleted.
	spoolDir string

	// saveMu protects the debounce timer, which is scheduled from signal()
	// while s.mu is held and fires on its own goroutine. saveWrites is public
	// observability for the debounce behaviour (and for its regression test).
	saveMu     sync.Mutex
	saveTimer  *time.Timer
	saveWrites atomic.Int64
}

// NewStore creates an empty store with a coalescing change signal.
func NewStore() *Store {
	return &Store{changed: make(chan struct{}, 1)}
}

// Changed yields at most one pending notification, regardless of how many
// requests arrived between two frames.
func (s *Store) Changed() <-chan struct{} { return s.changed }

// signal must only be called with s.mu held. A failed auto-save is
// deliberately not reported to the caller: capturing traffic must never fail
// because a disk became read-only.
func (s *Store) signal() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
	if s.autoSave != "" {
		s.scheduleAutoSave(s.autoSave)
	}
}

// scheduleAutoSave resets a single coalescing timer. The callback takes s.mu
// itself; it never runs under saveMu, so there is no lock inversion with
// signal(), which holds s.mu and then takes saveMu.
func (s *Store) scheduleAutoSave(path string) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.saveTimer != nil {
		s.saveTimer.Stop()
	}
	s.saveTimer = time.AfterFunc(autoSaveDebounce, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.autoSave != path {
			return
		}
		if err := s.writeSnapshotLocked(path); err == nil {
			s.saveWrites.Add(1)
		}
	})
}

func (s *Store) stopSaveTimer() {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.saveTimer != nil {
		s.saveTimer.Stop()
		s.saveTimer = nil
	}
}

// AutoSaveWrites counts completed debounced snapshots (plus the initial
// write from EnableAutoSave). It makes the debounce observable instead of
// relying on timing alone.
func (s *Store) AutoSaveWrites() int64 { return s.saveWrites.Load() }

// FlushAutoSave writes the current snapshot immediately and cancels a pending
// debounce timer. GUI actions (export, quit, toggle) and tests use it when
// they need a durable file at a known point instead of "within 200ms".
func (s *Store) FlushAutoSave() error {
	s.stopSaveTimer()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.autoSave == "" {
		return nil
	}
	if err := s.writeSnapshotLocked(s.autoSave); err != nil {
		return err
	}
	s.saveWrites.Add(1)
	return nil
}

// SetMaxSessions caps the retained session count; older sessions are evicted
// on the next Add. Zero disables the cap.
func (s *Store) SetMaxSessions(n int) {
	s.mu.Lock()
	if n < 0 {
		n = 0
	}
	s.maxSessions = n
	s.trimLocked()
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
	// Write once immediately so a short-lived process still leaves a log.
	s.saveWrites.Add(1)
	return s.writeSnapshotLocked(path)
}

// DisableAutoSave flushes the final state, then stops persisting changes
// without deleting the file.
func (s *Store) DisableAutoSave() {
	s.mu.Lock()
	path := s.autoSave
	s.autoSave = ""
	if path != "" {
		if err := s.writeSnapshotLocked(path); err == nil {
			s.saveWrites.Add(1)
		}
	}
	s.mu.Unlock()
	s.stopSaveTimer()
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

// SetSpoolDir records the proxy's body-spool directory for cleanup. It is
// called from Proxy.SetSpoolDir so the store never guesses a path.
func (s *Store) SetSpoolDir(dir string) {
	s.mu.Lock()
	s.spoolDir = dir
	s.mu.Unlock()
}

// removeSpooledBodyLocked deletes a session's full-body file. It must be
// called with s.mu held, and only for records that are actually being evicted.
func (s *Store) removeSpooledBodyLocked(r *Record) {
	if r == nil || !spoolPathAllowed(s.spoolDir, r.BodyPath) {
		return
	}
	_ = os.Remove(r.BodyPath)
}

func (s *Store) discardRecordsLocked(removed []*Record) {
	for _, r := range removed {
		s.removeSpooledBodyLocked(r)
	}
}

// trimLocked evicts the oldest sessions until the cap is met, skipping
// pinned ones. If more sessions are pinned than the cap allows, the cap
// yields: protection must never silently discard the operator's pins.
func (s *Store) trimLocked() {
	if s.maxSessions <= 0 || len(s.records) <= s.maxSessions {
		return
	}
	cut := len(s.records) - s.maxSessions
	out := make([]*Record, 0, len(s.records))
	var discarded []*Record
	for _, r := range s.records {
		if cut > 0 && !r.Pinned {
			discarded = append(discarded, r)
			cut--
			continue
		}
		out = append(out, r)
	}
	if len(discarded) == 0 {
		return
	}
	s.discardRecordsLocked(discarded)
	s.records = out
}

// detachRecord owns every slice it stores, so a proxy goroutine and the GUI
// can never share mutable memory. Every new slice field added to Record must
// be listed here as well; forgetting one reintroduces a data race between a
// capture goroutine writing Frames/RuleHits and a GUI frame reading them.
func detachRecord(r *Record) *Record {
	c := cloneRecordValue(r)
	return &c
}

func cloneRecordValue(r *Record) Record {
	c := *r
	c.ReqHeaders = append([]Header(nil), r.ReqHeaders...)
	c.RespHeaders = append([]Header(nil), r.RespHeaders...)
	c.ReqRaw = append([]byte(nil), r.ReqRaw...)
	c.RespRaw = append([]byte(nil), r.RespRaw...)
	c.RuleHits = append([]string(nil), r.RuleHits...)
	c.ScriptHits = append([]string(nil), r.ScriptHits...)
	c.Tags = append([]string(nil), r.Tags...)
	c.Frames = append([]Frame(nil), r.Frames...)
	return c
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
		out = append(out, cloneRecordValue(r))
	}
	return out
}

// Get returns one record by ID.
func (s *Store) Get(id int) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.records {
		if r.ID == id {
			return cloneRecordValue(r), true
		}
	}
	return Record{}, false
}

// Clear drops every session.
// Clear removes every unpinned session. Pinned rows stay so the operator can
// keep a reference exchange while capturing fresh traffic; use Delete for an
// explicit removal of a pinned row.
func (s *Store) Clear() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Record, 0, len(s.records))
	var discarded []*Record
	for _, r := range s.records {
		if r.Pinned {
			out = append(out, r)
		} else {
			discarded = append(discarded, r)
		}
	}
	if len(discarded) == 0 {
		return 0
	}
	s.discardRecordsLocked(discarded)
	s.records = out
	s.signal()
	return len(discarded)
}

// Len returns the number of stored sessions.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}
