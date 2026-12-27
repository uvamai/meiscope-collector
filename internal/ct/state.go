package ct

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
)

// seenRetention is how long a fingerprint stays in the dedupe set: longer
// than the longest publicly trusted validity (398 days).
const seenRetention = 400 * 24 * time.Hour

// State is the poller's progress between cycles: Cert Spotter cursors, the
// next index per log, and the fingerprints (and serials) already submitted.
// It holds public CT data only, never credentials.
type State struct {
	// Epoch names the privacy mode and key in which everything else here was
	// submitted (privacy.Policy.Epoch); see Enter.
	Epoch            string               `json:"epoch,omitempty"`
	CertSpotterAfter map[string]string    `json:"certspotter_after"`
	LogNext          map[string]uint64    `json:"log_next"`
	Seen             map[string]time.Time `json:"seen"`
	SeenSerials      map[string]time.Time `json:"seen_serials"`

	loaded string // the epoch in the file when it was last read or written
}

// firstEpoch is the epoch of a file that names none: observations were sent as
// they are before there was a mode. Such a file is still written without it.
const firstEpoch = "full"

var (
	// ErrNoEpoch is returned by Save for a state that Enter was not called on.
	ErrNoEpoch = errors.New("CT state: no privacy mode is set")
	// ErrOtherEpoch is returned by Save when another process has saved progress
	// of another mode or key meanwhile. The file is not changed.
	ErrOtherEpoch = errors.New("CT state: another process saved progress in another privacy mode or with another hostname key; the progress of this one is not saved")
)

// Enter makes st the progress in epoch, and is called before each poll. With
// progress of another epoch the core knows the certificates under names that do
// not fit any more, so Cert Spotter is read again from the beginning and nothing
// counts as submitted. The positions in the logs stay: a log without one can
// start at its current end (Poller.StartAtHead), and everything before that
// would be skipped too. logs is how many logs are not read again therefore, and
// changed whether the progress was of another epoch.
func (s *State) Enter(epoch string) (logs int, changed bool) {
	was := s.Epoch
	s.Epoch = epoch
	if was == epoch || was == "" {
		return 0, false
	}
	clear(s.CertSpotterAfter)
	clear(s.Seen)
	clear(s.SeenSerials)
	return len(s.LogNext), true
}

// NewState returns an empty state.
func NewState() *State {
	return &State{
		CertSpotterAfter: map[string]string{},
		LogNext:          map[string]uint64{},
		Seen:             map[string]time.Time{},
		SeenSerials:      map[string]time.Time{},
	}
}

// LoadState reads a state file; a missing file is an empty state.
func LoadState(path string) (*State, error) {
	st := NewState()
	b, err := fsutil.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil // of no epoch: nothing was submitted
	}
	if err != nil {
		return nil, fmt.Errorf("read CT state: %w", err)
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("parse CT state %s: %w", path, err)
	}
	if st.CertSpotterAfter == nil {
		st.CertSpotterAfter = map[string]string{}
	}
	if st.LogNext == nil {
		st.LogNext = map[string]uint64{}
	}
	if st.Seen == nil {
		st.Seen = map[string]time.Time{}
	}
	if st.SeenSerials == nil {
		st.SeenSerials = map[string]time.Time{}
	}
	if st.Epoch == "" {
		st.Epoch = firstEpoch
	}
	st.loaded = st.Epoch
	return st, nil
}

// Save writes the state atomically (temporary file, then rename). It looks at
// the file first (ErrOtherEpoch), so that a run that began before a change of the
// mode does not bring its progress back. That is no lock: on an enrolled host
// statedir.PrivacyLock keeps such a change away from every run.
func (s *State) Save(path string) error {
	if s.Epoch == "" {
		return ErrNoEpoch
	}
	now, err := LoadState(path)
	if err != nil {
		return err
	}
	if now.Epoch != "" && now.Epoch != s.Epoch && now.Epoch != s.loaded {
		return ErrOtherEpoch
	}
	out := *s
	if out.Epoch == firstEpoch {
		out.Epoch = ""
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("CT state dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ct-state-*")
	if err != nil {
		return fmt.Errorf("write CT state: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("write CT state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("write CT state: %w", err)
	}
	if err := (fsutil.OS{}).Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("write CT state: %w", err)
	}
	s.loaded = s.Epoch
	return nil
}

// prune drops dedupe entries older than seenRetention.
func (s *State) prune(now time.Time) {
	for k, t := range s.Seen {
		if now.Sub(t) > seenRetention {
			delete(s.Seen, k)
		}
	}
	for k, t := range s.SeenSerials {
		if now.Sub(t) > seenRetention {
			delete(s.SeenSerials, k)
		}
	}
}
