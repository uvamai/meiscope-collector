package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sync"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// CursorStore persists each adapter instance's cursor in one JSON file.
// An empty path keeps cursors in memory only.
type CursorStore struct {
	path  string
	epoch string
	mu    sync.Mutex
	m     map[string]Cursor
	// loaded is the epoch in the file when it was last read or written; empty:
	// there was no file.
	loaded string
}

// firstEpoch is the epoch of a file that is only the cursors by instance:
// observations were sent as they are before there was a mode. Such a file is
// still written in that form.
const firstEpoch = "full"

// cursorFile is the file in every other epoch.
type cursorFile struct {
	Epoch   string            `json:"epoch"`
	Cursors map[string]Cursor `json:"cursors"`
}

var (
	errNoEpoch = errors.New("adapter cursors: no privacy mode is set")
	// ErrOtherEpoch is returned by Set when another process has saved cursors of
	// another mode or key meanwhile. The file is not changed.
	ErrOtherEpoch = errors.New("another process saved cursors in another privacy mode or with another hostname key")
)

// LoadCursors opens the cursor file at path (missing: empty store). epoch names
// the privacy mode and key in which observations are sent now
// (privacy.Policy.Epoch). Cursors of another one are not used, so that every
// instance is read again from the beginning (Changed): the core knows what was
// sent before under names that do not fit any more. They stay in the file until
// the first Set.
func LoadCursors(path, epoch string) (*CursorStore, error) {
	if epoch == "" {
		return nil, errNoEpoch
	}
	s := &CursorStore{path: path, epoch: epoch, m: map[string]Cursor{}}
	if path == "" {
		return s, nil
	}
	m, of, err := readCursors(path)
	if err != nil {
		return nil, err
	}
	if s.loaded = of; of == epoch && m != nil {
		s.m = m
	}
	return s, nil
}

// readCursors returns the cursors at path and their epoch, which is empty when
// there is no file.
func readCursors(path string) (map[string]Cursor, string, error) {
	b, err := fsutil.ReadFile(path) // another run can be replacing it
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("adapter cursors: %w", err)
	}
	var m map[string]Cursor
	if err = json.Unmarshal(b, &m); err == nil {
		return m, firstEpoch, nil // also with instances named "epoch" and "cursors"
	}
	var f cursorFile
	if json.Unmarshal(b, &f) == nil && f.Epoch != "" {
		return f.Cursors, f.Epoch, nil
	}
	return nil, "", fmt.Errorf("adapter cursors %s: %w", path, err)
}

// Changed reports whether the file held cursors of another epoch when it was
// opened.
func (s *CursorStore) Changed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loaded != "" && s.loaded != s.epoch
}

// Get returns the stored cursor of an instance.
func (s *CursorStore) Get(name string) Cursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[name]
}

// Set stores an instance's cursor durably. It looks at the file first
// (ErrOtherEpoch), so that a run that began before a change of the mode does not
// bring its cursors back. That is no lock: on an enrolled host
// statedir.PrivacyLock keeps such a change away from every run.
func (s *CursorStore) Set(name string, c Cursor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save(func() { s.m[name] = c })
}

// Reset forgets every cursor, durably and in the present epoch, so that each
// instance is read again from the beginning. It comes before observations are
// dropped that the cursors count as read: also when the mode is changed back later,
// the cursors from before do not count again.
func (s *CursorStore) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save(func() { clear(s.m) })
}

// save makes change and writes the file. After an error of the look at the file
// nothing is changed.
func (s *CursorStore) save(change func()) error {
	if s.path == "" {
		change()
		return nil
	}
	_, of, err := readCursors(s.path)
	if err != nil {
		return err
	}
	if of != "" && of != s.epoch && of != s.loaded {
		return ErrOtherEpoch
	}
	change()
	var file any = s.m
	if s.epoch != firstEpoch {
		file = cursorFile{Epoch: s.epoch, Cursors: s.m}
	}
	b, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(s.path, b); err != nil {
		return err
	}
	s.loaded = s.epoch
	return nil
}

// Sink takes observations durably (the buffer) or delivers them (submit).
type Sink interface {
	Enqueue(ctx context.Context, obs []submit.Observation) error
}

// RunResult summarises one RunOnce.
type RunResult struct {
	Observations int
	// Withheld counts the observations the sink did not take because the core
	// has them switched off (submit.ErrWithheld); the cursor was not advanced.
	Withheld int
	Stats    map[string]int
}

// RunOnce syncs one adapter instance from its stored cursor, hands the
// observations to the sink and only then advances the cursor, so a failure
// anywhere before that repeats the same delta next time instead of losing it.
// The same holds, without an error, for a sink that answers
// submit.ErrWithheld: the delta is read again each run until the core takes it.
func RunOnce(ctx context.Context, env Env, cfg Config, cursors *CursorStore, sink Sink) (RunResult, error) {
	f, ok := Lookup(cfg.Adapter)
	if !ok {
		return RunResult{}, fmt.Errorf("unknown adapter %q (known: %v)", cfg.Adapter, Names())
	}
	if err := cfg.Check(); err != nil {
		return RunResult{}, err
	}
	a := f(env)
	if err := a.Validate(cfg); err != nil {
		return RunResult{}, fmt.Errorf("adapter %s: %w", cfg.Name, err)
	}
	res, err := a.Sync(ctx, cfg, cursors.Get(cfg.Name))
	if err != nil {
		return RunResult{}, fmt.Errorf("adapter %s: %w", cfg.Name, err)
	}
	if len(res.Observations) > 0 {
		err := sink.Enqueue(ctx, res.Observations)
		if errors.Is(err, submit.ErrWithheld) {
			local, _ := submit.SplitLocalStore(res.Observations)
			return RunResult{Observations: len(res.Observations), Withheld: len(local), Stats: res.Stats}, nil
		}
		if err != nil {
			return RunResult{}, fmt.Errorf("adapter %s: %w", cfg.Name, err)
		}
	}
	if err := cursors.Set(cfg.Name, res.Cursor); err != nil {
		return RunResult{Observations: len(res.Observations), Stats: res.Stats}, fmt.Errorf("adapter %s: observations buffered but cursor not saved (they will be read again): %w", cfg.Name, err)
	}
	return RunResult{Observations: len(res.Observations), Stats: res.Stats}, nil
}
