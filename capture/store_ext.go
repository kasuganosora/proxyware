package capture

// Delete removes sessions by ID and returns how many were actually removed.
// A no-op delete does not signal the UI or rewrite the auto-save snapshot.
func (s *Store) Delete(ids ...int) int {
	want := make(map[int]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	return s.deleteWhere(func(r *Record) bool { return want[r.ID] })
}

// DeleteMatching removes every session satisfying a structured filter. An
// empty filter matches everything, so callers must opt into a full clear
// explicitly with Clear().
func (s *Store) DeleteMatching(f Filter) int {
	return s.deleteWhere(func(r *Record) bool { return f.Match(r) })
}

func (s *Store) deleteWhere(match func(*Record) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Record, 0, len(s.records))
	var discarded []*Record
	for _, r := range s.records {
		if match(r) {
			discarded = append(discarded, r)
			continue
		}
		out = append(out, r)
	}
	if len(discarded) == 0 {
		return 0
	}
	s.discardRecordsLocked(discarded)
	s.records = out
	s.signal()
	return len(discarded)
}

// Annotate sets the operator's note and tags on one session.
func (s *Store) Annotate(id int, note string, tags []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ID == id {
			r.Note = note
			r.Tags = append([]string(nil), tags...)
			s.signal()
			return true
		}
	}
	return false
}

// SetPinned toggles the protection flag on one session. Pinned sessions
// survive 清空 and max-sessions eviction, but an explicit Delete still wins.
func (s *Store) SetPinned(id int, on bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ID == id {
			if r.Pinned == on {
				return true
			}
			r.Pinned = on
			s.signal()
			return true
		}
	}
	return false
}

// PinnedCount is what the GUI shows when 清空 keeps protected rows behind.
func (s *Store) PinnedCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, r := range s.records {
		if r.Pinned {
			n++
		}
	}
	return n
}

// AddTag appends a tag without disturbing existing ones.
func (s *Store) AddTag(id int, tag string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ID == id {
			for _, existing := range r.Tags {
				if existing == tag {
					return true
				}
			}
			r.Tags = append(r.Tags, tag)
			s.signal()
			return true
		}
	}
	return false
}
