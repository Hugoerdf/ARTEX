package lab

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// FileEventStore is the persisted, append-only Event Store: one JSON
// object per line, opened O_APPEND|O_CREATE and never truncated or
// rewritten. On open, existing content is loaded and every run's hash
// chain is verified — a corrupted or tampered store refuses to open
// (fail-closed) instead of silently continuing a broken chain. Each
// Append fsyncs before returning, so an acknowledged event survives a
// crash. The file is created 0600 inside a 0700 directory: events are
// evaluator provenance, not participant-readable state.
type FileEventStore struct {
	mu     sync.Mutex
	path   string
	f      *os.File
	events []RunEvent
	byRun  map[string][]RunEvent
}

// OpenEventStore opens (creating if needed) the store at path and
// verifies all persisted chains before accepting new appends.
func OpenEventStore(path string) (*FileEventStore, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: event store path required", ErrInvalidRecord)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("lab: event store dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lab: event store open: %w", err)
	}
	s := &FileEventStore{path: path, f: f, byRun: map[string][]RunEvent{}}
	if err := s.load(); err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

func (s *FileEventStore) load() error {
	if _, err := s.f.Seek(0, 0); err != nil {
		return fmt.Errorf("lab: event store seek: %w", err)
	}
	sc := bufio.NewScanner(s.f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(raw) == 0 {
			return fmt.Errorf("%w: event store line %d empty", ErrInvalidRecord, line)
		}
		var e RunEvent
		if err := decodeStrict(raw, &e); err != nil {
			return fmt.Errorf("lab: event store line %d: %w", line, err)
		}
		s.events = append(s.events, e)
		s.byRun[e.RunID] = append(s.byRun[e.RunID], e)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("lab: event store read: %w", err)
	}
	for runID, evs := range s.byRun {
		if err := VerifyChain(evs); err != nil {
			return fmt.Errorf("lab: event store run %q: %w", runID, err)
		}
	}
	return nil
}

// Append persists one event. It must extend its run's chain exactly:
// next sequence number, prev_hash equal to the current head, valid
// self-hash. Anything else — replay, fork, gap, tampered hash — is
// refused and nothing is written.
func (s *FileEventStore) Append(e RunEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return fmt.Errorf("%w: event store closed", ErrInvalidRecord)
	}
	if e.SchemaVersion != SchemaVersion || e.RunID == "" {
		return fmt.Errorf("%w: event schema/run_id required", ErrInvalidRecord)
	}
	if eventHash(e) != e.Hash {
		return fmt.Errorf("%w: event %d hash mismatch", ErrInvalidRecord, e.Seq)
	}
	chain := s.byRun[e.RunID]
	if e.Seq != int64(len(chain)+1) {
		return fmt.Errorf("%w: event seq %d, want %d for run %q", ErrInvalidRecord, e.Seq, len(chain)+1, e.RunID)
	}
	prev := ""
	if len(chain) > 0 {
		prev = chain[len(chain)-1].Hash
	}
	if e.PrevHash != prev {
		return fmt.Errorf("%w: event %d prev_hash mismatch", ErrInvalidRecord, e.Seq)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := s.f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("lab: event store write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("lab: event store sync: %w", err)
	}
	s.events = append(s.events, e)
	s.byRun[e.RunID] = append(chain, e)
	return nil
}

// Events returns a copy of one run's persisted chain, in order.
func (s *FileEventStore) Events(runID string) []RunEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RunEvent(nil), s.byRun[runID]...)
}

// Runs lists run IDs present in the store, sorted by first appearance.
func (s *FileEventStore) Runs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, e := range s.events {
		if !seen[e.RunID] {
			seen[e.RunID] = true
			out = append(out, e.RunID)
		}
	}
	return out
}

// Close releases the file. Appends after Close fail.
func (s *FileEventStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
