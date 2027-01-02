package identity

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// JournalFile records a replacement of the identity that is under way
// (Reservation.Replace): which files were put aside, and under which names.
// While it is there the directory is in the middle of a replacement, and
// Recover either finishes it or puts the old files back.
const JournalFile = "replace.journal"

// AsidePrefix begins the names of the files that a replacement put aside:
// AsidePrefix, the time, a dot and the old name.
const AsidePrefix = "replaced-"

// replaceOrder is the order in which the old identity is put aside:
// identity.pem first, so that from the first step on the directory holds no
// identity that could be loaded with a file of the other one. It goes back last.
var replaceOrder = []string{identityFile, caFile, scopeKeysFile, metaFile, PendingFile, DamagedFile}

// oldKeys are the old files deleted once a replacement is done: they hold
// the old private key, which nothing may use any more.
var oldKeys = []string{identityFile, PendingFile, DamagedFile}

var asideName = regexp.MustCompile(`^replaced-[0-9]{8}T[0-9]{6}Z(-[0-9]{1,2})?$`)

// maxJournal bounds what Recover reads of JournalFile.
const maxJournal = 64 << 10

type journal struct {
	Version int      `json:"version"`
	Aside   string   `json:"aside"`
	Names   []string `json:"names"`
	Done    bool     `json:"done,omitempty"`
}

func (j journal) aside(name string) string { return j.Aside + "." + name }

// Replaced says what a replacement put aside and kept.
type Replaced struct {
	Aside string   // the names of the kept files are Aside + "." + the old name
	Kept  []string // the old names of the kept files
	// Leftover, when not nil, says why the old private key or JournalFile is
	// still there. The new identity is in place all the same; the next start of
	// the service or enrol removes them.
	Leftover error
}

// ErrNotPutBack marks a failed replacement whose old files could not all be
// put back. JournalFile is kept, so that Recover can try again.
var ErrNotPutBack = errors.New("the old files could not all be put back")

// asideRename renames one file in the state directory for a replacement. It is
// a variable so that a test can make any step fail.
var asideRename = func(d *statedir.Dir, from, to string) error { return d.Rename(from, to) }

// asideRemove removes one file for a replacement; a variable for tests too.
var asideRemove = func(d *statedir.Dir, name string) error { return d.Remove(name) }

// Replace is Save for a directory that holds an identity already, under the
// locks of the reservation. It puts the old identity files aside, then the
// names in data that are there, writes fresh (by name; each name must be one
// that was put aside), and saves the new identity. If any step fails, every
// file put aside gets its old name back, and the new identity is not kept.
// Once the new identity is saved, the old private key is deleted; the other
// files put aside are kept, as Replaced names them.
func (r *Reservation) Replace(core string, key crypto.Signer, cred Credentials, data []string, fresh map[string][]byte, now time.Time) (*Store, Replaced, error) {
	if r.lock == nil {
		return nil, Replaced{}, errors.New("state directory: its reservation was given back before the identity was replaced")
	}
	p, err := check(key, cred)
	if err != nil {
		return nil, Replaced{}, err
	}
	files, err := openStateDir(r.dir, nil)
	if err != nil {
		return nil, Replaced{}, fmt.Errorf("state directory: %w", err)
	}
	defer func() { _ = files.Close() }()
	have, err := entries(files.Dir)
	if err != nil {
		return nil, Replaced{}, err
	}
	if have[JournalFile] {
		return nil, Replaced{}, errors.New("state directory: a replacement is under way already (" + JournalFile + ")")
	}
	if !have[identityFile] {
		return nil, Replaced{}, errors.New("state directory: there is no identity to replace")
	}
	j := journal{Version: 1}
	for _, n := range slices.Concat(replaceOrder, data) {
		if have[n] && !slices.Contains(j.Names, n) && n != JournalFile {
			j.Names = append(j.Names, n)
		}
	}
	for name := range fresh {
		if !slices.Contains(j.Names, name) || slices.Contains(replaceOrder, name) {
			return nil, Replaced{}, fmt.Errorf("state directory: %s is not a file that is put aside", name)
		}
	}
	if j.Aside, err = freeAside(have, j.Names, now); err != nil {
		return nil, Replaced{}, err
	}
	if err := writeJournal(files, j); err != nil {
		_ = files.Remove(JournalFile)
		return nil, Replaced{}, fmt.Errorf("state directory: %w; nothing was put aside", err)
	}
	s := &Store{dir: r.dir}
	err = func() error {
		for _, n := range j.Names {
			if err := asideRename(files.Dir, n, j.aside(n)); err != nil {
				return err
			}
		}
		if err := files.SyncDir("."); err != nil {
			return err
		}
		for _, n := range slices.Sorted(maps.Keys(fresh)) {
			if err := fsutil.Replace(files, n, fresh[n]); err != nil {
				return err
			}
		}
		return s.write(files, core, key, cred, p, true)
	}()
	if err != nil {
		if uerr := undo(files.Dir, j); uerr != nil {
			return nil, Replaced{}, fmt.Errorf("%w, and %w (%w): they are in %s under names that begin with %s; %s is kept, and the next start of the service or the next enrol puts them back", err, ErrNotPutBack, uerr, r.dir, j.Aside, JournalFile)
		}
		return nil, Replaced{}, err
	}
	rep := Replaced{Aside: j.Aside, Leftover: finish(files.Dir, files, j)}
	for _, n := range j.Names {
		if !slices.Contains(oldKeys, n) {
			rep.Kept = append(rep.Kept, n)
		}
	}
	return s, rep, nil
}

// freeAside returns a prefix for the names put aside that no entry has yet.
func freeAside(have map[string]bool, names []string, now time.Time) (string, error) {
	base := AsidePrefix + now.UTC().Format("20060102T150405Z")
	for i := 1; i < 100; i++ {
		a := base
		if i > 1 {
			a += "-" + strconv.Itoa(i)
		}
		if !slices.ContainsFunc(names, func(n string) bool { return have[a+"."+n] }) {
			return a, nil
		}
	}
	return "", fmt.Errorf("state directory: no free name to put the old files aside under %s", base)
}

// entries returns the names in the state directory.
func entries(d *statedir.Dir) (map[string]bool, error) {
	list, err := d.ReadDir(".")
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(list))
	for _, e := range list {
		have[e.Name()] = true
	}
	return have, nil
}

func writeJournal(fsys fsutil.FS, j journal) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return fsutil.Replace(fsys, JournalFile, append(b, '\n'))
}

// undo puts the old files back. A new identity.pem goes first, so that no new
// identity is ever loaded with an old file; then the new identity files that
// had no old file of that name; then the old files get their names back,
// identity.pem last. It can be run again after it was cut off at any step.
func undo(d *statedir.Dir, j journal) error {
	have, err := entries(d)
	if err != nil {
		return err
	}
	if have[j.aside(identityFile)] {
		if have[identityFile] {
			if err := asideRemove(d, identityFile); err != nil {
				return err
			}
			if err := d.SyncDir("."); err != nil {
				return err
			}
		}
		for _, n := range ownNames {
			if have[n] && !slices.Contains(j.Names, n) {
				if err := asideRemove(d, n); err != nil {
					return err
				}
			}
		}
	}
	for i := len(j.Names) - 1; i >= 0; i-- {
		if n := j.Names[i]; have[j.aside(n)] {
			if err := asideRename(d, j.aside(n), n); err != nil {
				return err
			}
		}
	}
	if err := d.SyncDir("."); err != nil {
		return err
	}
	return asideRemove(d, JournalFile)
}

// finish ends a replacement whose new identity is saved: it marks the journal
// done, deletes the old private key and then the journal.
func finish(d *statedir.Dir, fsys fsutil.FS, j journal) error {
	if !j.Done {
		j.Done = true
		if err := writeJournal(fsys, j); err != nil {
			return fmt.Errorf("the old private key is still in %s (%w)", j.aside(identityFile), err)
		}
	}
	var errs []error
	for _, n := range oldKeys {
		if err := asideRemove(d, j.aside(n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("the old private key could not be deleted: %w", err)
	}
	if err := d.SyncDir("."); err != nil {
		return err
	}
	return asideRemove(d, JournalFile)
}

// recoverLocked ends an interrupted replacement in d, if there is one. The
// caller holds statedir.PrivacyLock alone and the lock for the identity files.
// A new identity.pem beside the old one put aside means the new identity was
// saved whole (it is written last): the replacement is finished. Otherwise the
// old files are put back.
func recoverLocked(d *statedir.Dir) (bool, error) {
	raw, _, err := d.Read(JournalFile, maxJournal)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	j, err := parseJournal(raw, err)
	if err != nil {
		return true, fmt.Errorf("an interrupted enrol --replace left %s, which cannot be read (%w): nothing was changed. The old files have names that begin with %s; see docs/install.md, Enrolling again", JournalFile, err, AsidePrefix)
	}
	have, err := entries(d)
	if err != nil {
		return true, err
	}
	if j.Done || (have[j.aside(identityFile)] && have[identityFile]) {
		err = finish(d, d, j)
	} else {
		err = undo(d, j)
	}
	if err == nil {
		err = d.Clean(JournalFile) // what a write of it that was cut off left
	}
	return true, err
}

func parseJournal(raw []byte, err error) (journal, error) {
	var j journal
	if err != nil {
		return j, err
	}
	if err := json.Unmarshal(raw, &j); err != nil {
		return j, err
	}
	if j.Version != 1 || !asideName.MatchString(j.Aside) || len(j.Names) == 0 || j.Names[0] != identityFile || len(j.Names) > 64 {
		return j, errors.New("not a journal of this version")
	}
	for i, n := range j.Names {
		if n == JournalFile || slices.Contains(j.Names[:i], n) || !plainEntry(n) {
			return j, fmt.Errorf("the name %q", n)
		}
	}
	return j, nil
}

// plainEntry says that n names an entry of the directory itself.
func plainEntry(n string) bool {
	return n != "" && n != "." && n != ".." && !slices.ContainsFunc([]rune(n), func(r rune) bool { return r == '/' || r == '\\' })
}

// Recover ends a replacement of the identity in dir that was interrupted, by a
// power loss for example (see recoverLocked). It reports whether there was one.
// With none it takes no lock and changes nothing.
func Recover(dir string) (bool, error) {
	d, err := statedir.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = d.Close() }()
	if have, err := entries(d); err != nil || !have[JournalFile] {
		return false, err
	}
	mode, err := d.Lock(context.Background(), statedir.PrivacyLock, statedir.Exclusive, lockWait)
	if err != nil {
		return true, err
	}
	defer func() { _ = mode.Unlock() }()
	lock, err := stateFiles{Dir: d}.lock()
	if err != nil {
		return true, err
	}
	defer func() { _ = lock.Unlock() }()
	return recoverLocked(d)
}

// Recover is Recover for the reserved directory, under the locks that the
// reservation holds.
func (r *Reservation) Recover() (bool, error) {
	if r.lock == nil {
		return false, errors.New("state directory: its reservation was given back")
	}
	d, err := statedir.Open(r.dir)
	if err != nil {
		return false, err
	}
	defer func() { _ = d.Close() }()
	return recoverLocked(d)
}
