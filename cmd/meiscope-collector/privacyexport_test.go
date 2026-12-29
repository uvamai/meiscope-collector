package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
)

// exportTo runs "privacy export --out file".
func exportTo(t *testing.T, env map[string]string, file string) (out string, err error) {
	t.Helper()
	out, told, err := privacyRunBoth(t, env, nil, "export", "--out", file)
	if told != "" {
		t.Errorf("standard error: %s", told)
	}
	return out, err
}

func contentOf(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile(file) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestPrivacyExportWhichKey: only the key of the mark comes out, from the file that
// the service uses. In every other state nothing is written, and the text names what
// to do. It works while the mode is not offered.
func TestPrivacyExportWhichKey(t *testing.T) {
	a, b, c := privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
	const (
		notHere  = "is not here. If the settings of the service name another credential file, run the command with the same settings. If a backup has the key, put it back; nothing was written"
		begun    = "was begun and not finished: run privacy rotate again first; nothing was written"
		noMark   = "was begun and not finished: run privacy init again first; nothing was written"
		none     = "this collector has no hostname key"
		initHere = "run privacy init with the same settings first"
		noRead   = "a credential file cannot be read; nothing was written"
	)
	broken := storedKeys{key: "broken"}
	in := storedKeys{key: a.Text()}
	both := storedKeys{key: a.Text(), previous: c.Text()}
	changed := storedKeys{key: b.Text(), previous: a.Text()}
	for name, x := range map[string]struct {
		mark         string
		elsewhere    bool
		named, state storedKeys
		want         string // empty: the key a
	}{
		"the key":                                {a.ID(), false, noFile, in, ""},
		"with a previous one":                    {a.ID(), false, noFile, both, ""},
		"the settings name another file":         {a.ID(), true, in, noFile, ""},
		"another key in the state directory":     {a.ID(), true, both, storedKeys{key: c.Text()}, ""},
		"the state directory has a broken file":  {a.ID(), true, in, broken, ""},
		"no mark, a key":                         {"", false, noFile, in, noMark},
		"no mark, a key in the state directory":  {"", true, noFile, in, noMark},
		"no mark, only a previous key":           {"", false, noFile, storedKeys{previous: a.Text()}, none},
		"no mark, no file":                       {"", false, noFile, noFile, none},
		"no mark, a broken file":                 {"", false, noFile, broken, noRead},
		"no mark, a broken file, settings":       {"", true, noFile, broken, noRead},
		"a rotation was begun":                   {a.ID(), false, noFile, changed, begun},
		"begun, named file":                      {a.ID(), true, changed, in, begun},
		"begun in the state directory":           {a.ID(), true, in, changed, begun},
		"the other half of a rotation":           {b.ID(), true, in, changed, begun},
		"another key":                            {a.ID(), false, noFile, storedKeys{key: b.Text()}, notHere},
		"another key, and a different one":       {a.ID(), false, noFile, storedKeys{key: b.Text(), previous: c.Text()}, notHere},
		"the key of the mark is only the former": {a.ID(), false, noFile, storedKeys{previous: a.Text()}, notHere},
		"a damaged key":                          {a.ID(), false, noFile, storedKeys{key: "x"}, notHere},
		"no file":                                {a.ID(), false, noFile, noFile, notHere},
		"a broken file":                          {a.ID(), false, noFile, broken, noRead},
		"a damaged key in the named file":        {a.ID(), true, storedKeys{key: "x"}, in, notHere},
		"not yet in the named file":              {a.ID(), true, storedKeys{}, in, initHere},
		"not in the named file, which is gone":   {a.ID(), true, noFile, in, initHere},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTwoPlaces(t)
			setMark(t, p.dir, x.mark)
			for dir, k := range map[string]storedKeys{p.other: x.named, p.dir: x.state} {
				if k != broken {
					k.keep(t, dir)
					continue
				}
				in.keep(t, dir)
				if err := os.WriteFile(filesIn(dir).Path, []byte("zz-marker"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before, otherBefore := contentsOf(t, p.dir), contentsOf(t, p.other)
			to := t.TempDir()
			file := filepath.Join(to, "key")
			out, err := exportTo(t, p.settings(x.elsewhere, ""), file)
			if !maps.Equal(before, contentsOf(t, p.dir)) || !maps.Equal(otherBefore, contentsOf(t, p.other)) {
				t.Error("a file of the collector was changed")
			}
			if x.want == "" {
				if err != nil || contentOf(t, file) != a.Text()+"\n" || !strings.Contains(out, "Key id: "+a.ID()+" ") {
					t.Errorf("%v: %s", err, out)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), x.want) || out != "" || strings.Contains(err.Error(), "nobody can tell") {
				t.Errorf("%v: %s", err, out)
			}
			if left := contentsOf(t, to); len(left) != 0 {
				t.Errorf("%d files are left", len(left))
			}
			var pipe, told bytes.Buffer
			if err := privacyCmd(context.Background(), []string{"export", "--out", "-"}, mustNotRead{t}, &pipe, &told, envOf(p.settings(x.elsewhere, ""))); err == nil || pipe.Len() != 0 || told.Len() != 0 {
				t.Errorf("--out -: %v, %d bytes", err, pipe.Len())
			}
		})
	}
	t.Run("the names of a vault are damaged", func(t *testing.T) {
		p := newTwoPlaces(t)
		setMark(t, p.dir, a.ID())
		storeCredentials(t, p.dir, fmt.Sprintf(`{"hostname_key":%q,"#vault-names":"zz-marker"}`, a.Text()))
		file := filepath.Join(t.TempDir(), "key")
		if _, err := exportTo(t, p.settings(false, ""), file); err != nil || contentOf(t, file) != a.Text()+"\n" {
			t.Errorf("%v", err)
		}
	})
	t.Run("not enrolled", func(t *testing.T) {
		if _, err := exportTo(t, map[string]string{envStateDir: t.TempDir()}, filepath.Join(t.TempDir(), "key")); err == nil || !strings.Contains(err.Error(), "is not enrolled") {
			t.Errorf("%v", err)
		}
	})
}

// TestTheWayOnToExportWorks: what the refusals name, done as they say.
func TestTheWayOnToExportWorks(t *testing.T) {
	offerMode(t)
	a, b := privacy.NewKey(), privacy.NewKey()
	for name, x := range map[string]struct {
		mark         string
		elsewhere    bool
		named, state storedKeys
		args         []string
		want         privacy.Key
	}{
		"init":                   {"", false, noFile, storedKeys{key: a.Text()}, []string{"init"}, a},
		"init with the settings": {a.ID(), true, storedKeys{}, storedKeys{key: a.Text()}, []string{"init"}, a},
		"rotate":                 {a.ID(), false, noFile, storedKeys{key: b.Text(), previous: a.Text()}, []string{"rotate", newNames}, b},
	} {
		p := newTwoPlaces(t)
		setMark(t, p.dir, x.mark)
		x.named.keep(t, p.other)
		x.state.keep(t, p.dir)
		env, file := p.settings(x.elsewhere, ""), filepath.Join(t.TempDir(), "key")
		if _, err := exportTo(t, env, file); err == nil {
			t.Errorf("%s: not refused before", name)
		}
		if _, err := privacyRun(t, env, nil, x.args...); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := exportTo(t, env, file); err != nil || contentOf(t, file) != x.want.Text()+"\n" {
			t.Errorf("%s: export: %v", name, err)
		}
	}
}

// TestTheExportedKeySetsUpTheOthers: init on a second collector and rotate on a third
// one, which had another key, read the file as it is. The same host then has the same
// hash on all of them.
func TestTheExportedKeySetsUpTheOthers(t *testing.T) {
	offerMode(t)
	first := newTwoPlaces(t)
	if out, err := setUp(t, first.settings(false, ""), nil); err != nil || !strings.Contains(out, "privacy export writes it for them") {
		t.Fatalf("%v: %s", err, out)
	}
	key := storedKey(t, first.dir)
	file := filepath.Join(t.TempDir(), "key")
	if _, err := exportTo(t, first.settings(false, ""), file); err != nil {
		t.Fatal(err)
	}
	var pipe, told bytes.Buffer
	if err := privacyCmd(context.Background(), []string{"export", "--out", "-"}, mustNotRead{t}, &pipe, &told, envOf(first.settings(false, ""))); err != nil {
		t.Fatal(err)
	}
	noSecret(t, first.dir, told.String(), nil)
	if pipe.String() != contentOf(t, file) || !strings.Contains(told.String(), "Key id: "+key.ID()+" ") {
		t.Errorf("standard output is not what the file has: %s", told.String())
	}
	for _, args := range [][]string{{"init", "--key-file", "-"}, {"rotate", newNames, "--key-file", "-"}} {
		p := newTwoPlaces(t)
		if args[0] == "rotate" {
			setUpMode(t, p.dir)
		}
		if out, err := privacyRun(t, p.settings(false, ""), strings.NewReader(contentOf(t, file)), args...); err != nil || !strings.Contains(out, "privacy export writes") {
			t.Fatalf("%s: %v: %s", args[0], err, out)
		}
		mode, err := modeToCollect(context.Background(), envOf(p.settings(false, modeMetadataOnly)), true)
		if err != nil || mode.KeyID() != key.ID() || storedKey(t, p.dir).Text() != key.Text() {
			t.Errorf("%s: %q, %v", args[0], mode.KeyID(), err)
		}
	}
}

// TestExportTheFile: it is made, never replaced, and nowhere in the state directory.
func TestExportTheFile(t *testing.T) {
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	env := p.settings(false, "")
	to := t.TempDir()
	file := filepath.Join(to, "key")
	below := filepath.Join(p.dir, "below")
	if err := errors.Join(os.WriteFile(filepath.Join(to, "there"), []byte("mine"), 0o600), os.Mkdir(filepath.Join(to, "dir"), 0o700), os.Mkdir(below, 0o700)); err != nil {
		t.Fatal(err)
	}
	before, inState := contentsOf(t, to), contentsOf(t, p.dir)
	const exists, state = "a file or directory with this name already, and it is never overwritten", "must not be in the state directory of the collector"
	for path, want := range map[string]string{
		filepath.Join(to, "there"):         exists,
		filepath.Join(to, "dir"):           exists,
		filepath.Join(to, "new") + "/":     "this is the name of a directory: add the name of the file",
		filepath.Join(to, "missing", "x"):  "the hostname key was not written: ",
		filepath.Join(p.dir, "key"):        state,
		filepath.Join(below, "key"):        state,
		filepath.Join(below, "..", "key"):  state,
		filepath.Join(p.dir, ".", "a.txt"): state,
	} {
		if out, err := exportTo(t, env, path); err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("%s: %v", filepath.Base(path), err)
		}
	}
	if !maps.Equal(before, contentsOf(t, to)) || !maps.Equal(inState, contentsOf(t, p.dir)) {
		t.Error("something was written or changed")
	}
	// The relative path is one of where the command runs.
	t.Chdir(to)
	out, err := exportTo(t, env, "key")
	if err != nil || contentOf(t, file) != key.Text()+"\n" {
		t.Fatal(err)
	}
	for _, want := range []string{"2. Stop the service there and run, with the settings of that service,", "privacy init --key-file - < FILE", "privacy rotate --confirm-new-names --key-file - < FILE", "Get-Content FILE | meiscope-collector privacy ...", "Compare the key id", "Delete the file here and there", "can find out host names"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing: %s", want, out)
		}
	}
	if _, err := exportTo(t, env, file); err == nil || !strings.Contains(err.Error(), exists) {
		t.Errorf("a second time: %v", err)
	}
	delete(before, "key")
	now := contentsOf(t, to)
	delete(now, "key")
	if !maps.Equal(before, now) {
		t.Error("another file is there")
	}
}

// TestExportAfterOneThatWasKilled: a temporary file with the key can be left. The same
// command removes it, also when it then writes nothing, and removes nothing else.
func TestExportAfterOneThatWasKilled(t *testing.T) {
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	to := t.TempDir()
	file := filepath.Join(to, "key")
	left, others := (&keyDir{name: "key"}).tempPrefix()+"left", []string{".key-1", ".key", (&keyDir{name: "other"}).tempPrefix() + "left", "key.txt"}
	for i, want := range []string{"", "never overwritten"} {
		for _, name := range append([]string{left}, others...) {
			if err := os.WriteFile(filepath.Join(to, name), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := exportTo(t, p.settings(false, ""), file); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("run %d: %v", i, err)
		}
		there := slices.Sorted(maps.Keys(contentsOf(t, to)))
		if all := slices.Sorted(slices.Values(append([]string{"key"}, others...))); !slices.Equal(there, all) {
			t.Errorf("run %d: %q", i, there)
		}
	}
}

// badDisk is a disk on which one step fails.
type badDisk struct {
	*keyDir
	write, sync, link error
	made              func(fsutil.File)
}

type badFile struct {
	fsutil.File
	err error
}

func (f badFile) WriteAt(b []byte, at int64) (int, error) {
	if f.err != nil {
		n, _ := f.File.WriteAt(b[:len(b)/2], at)
		return n, f.err
	}
	return f.File.WriteAt(b, at)
}

func (d badDisk) CreateTemp(dir, pattern string) (fsutil.File, string, error) {
	f, name, err := d.keyDir.CreateTemp(dir, pattern)
	if err == nil && d.made != nil {
		d.made(f)
	}
	return badFile{f, d.write}, name, err
}

func (d badDisk) SyncDir(string) error { return d.sync }

// SyncName is what Windows asks instead of SyncDir.
func (d badDisk) SyncName(string) error { return d.sync }

func (d badDisk) Link(from, to string) error {
	if d.link != nil {
		was := linkPrivate
		defer func() { linkPrivate = was }()
		linkPrivate = func(*os.Root, string, string) error { return d.link }
	}
	return d.keyDir.Link(from, to)
}

// TestExportToABadDisk: the text says whether the file is there, and what it says to
// do works.
func TestExportToABadDisk(t *testing.T) {
	was := newKeyFS
	t.Cleanup(func() { newKeyFS = was })
	full := syscall.ENOSPC
	for name, c := range map[string]struct {
		disk  badDisk
		want  string
		there bool
	}{
		"full":              {badDisk{write: full}, "the hostname key was not written: " + full.Error(), false},
		"the name":          {badDisk{link: full}, "the hostname key was not written: " + full.Error(), false},
		"no second names":   {badDisk{link: syscall.EPERM}, "the hostname key was not written: this file system has no second names for files", false},
		"not on the disk":   {badDisk{sync: fmt.Errorf("zz-marker: %w", syscall.EIO)}, "but a power loss can still remove the file: look at it again before you rely on it", true},
		"nothing is broken": {badDisk{}, "", true},
	} {
		p := newTwoPlaces(t)
		key, _ := setUpMode(t, p.dir)
		to := t.TempDir()
		file := filepath.Join(to, "key")
		newKeyFS = func(d *keyDir) fsutil.LinkFS { b := c.disk; b.keyDir = d; return b }
		out, err := exportTo(t, p.settings(false, ""), file)
		if (err == nil) != (c.want == "") || err != nil && (!strings.Contains(err.Error(), c.want) || out != "") {
			t.Errorf("%s: %v, %s", name, err, out)
		}
		if err != nil && c.there != strings.Contains(err.Error(), "was written, key id "+key.ID()) {
			t.Errorf("%s: %v", name, err)
		}
		files := contentsOf(t, to)
		if c.there && (len(files) != 1 || files["key"] != key.Text()+"\n") || !c.there && len(files) != 0 {
			t.Errorf("%s: %d files", name, len(files))
		}
		newKeyFS = was
		if !c.there {
			if _, err := exportTo(t, p.settings(false, ""), file); err != nil {
				t.Errorf("%s, again: %v", name, err)
			}
		}
	}
}

// TestExportHoldsTheLock: it works beside a service, and waits while another command
// changes the setup or writes the key. No change can begin before the key is written.
func TestExportHoldsTheLock(t *testing.T) {
	was, wait := newKeyFS, setupWait
	t.Cleanup(func() { newKeyFS, setupWait = was, wait })
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	to := t.TempDir()
	for _, args := range [][]string{{"export", "--out", filepath.Join(to, "waited")}, {"status"}} {
		release := lockelsewhere.Hold(t, p.dir, statedir.PrivacyLock, statedir.Exclusive)
		time.AfterFunc(300*time.Millisecond, release)
		if _, err := privacyRun(t, p.settings(false, modeMetadataOnly), nil, args...); err != nil && !errors.Is(err, errNotCollecting) {
			t.Errorf("%s does not wait: %v", args[0], err)
		}
	}
	setupWait = 0
	seen := false
	env := func(name string) string {
		if name == envPrivacyMode { // status reads the setting between the files
			seen = !lockelsewhere.Free(t, p.dir, statedir.PrivacyLock)
		}
		return p.settings(false, "")[name]
	}
	if err := privacyCmd(context.Background(), []string{"status"}, mustNotRead{t}, io.Discard, io.Discard, env); !errors.Is(err, errNotCollecting) || !seen {
		t.Errorf("status: %v, the lock is held while it reads: %t", err, seen)
	}
	for name, c := range map[string]struct {
		lock string
		mode statedir.Mode
		want string
	}{
		"service":  {statedir.PrivacyLock, statedir.Shared, ""},
		"data":     {statedir.DataLock, statedir.Exclusive, ""},
		"identity": {statedir.IdentityLock, statedir.Exclusive, ""},
		"rotate":   {statedir.PrivacyLock, statedir.Exclusive, "another command is changing the setup of this collector now: run this command again later"},
	} {
		release := lockelsewhere.Hold(t, p.dir, c.lock, c.mode)
		file := filepath.Join(to, name)
		_, err := exportTo(t, p.settings(false, ""), file)
		_, serr := os.Lstat(file)
		if (err == nil) != (c.want == "") || err != nil && (err.Error() != c.want || !errors.Is(serr, fs.ErrNotExist)) {
			t.Errorf("beside %s: %v, %v", name, err, serr)
		}
		if out, err := privacyRun(t, p.settings(false, ""), nil, "status"); c.want != "" && (err == nil || err.Error() != c.want || out != "") {
			t.Errorf("status beside %s: %v, %s", name, err, out)
		} else if c.want == "" && !strings.HasPrefix(out, "Mode: ") {
			t.Errorf("status beside %s: %v", name, err)
		}
		release()
	}
	release := lockelsewhere.Hold(t, p.dir, statedir.CredentialsLock, statedir.Shared) // an export that shared it would go on
	if _, err := exportTo(t, p.settings(false, ""), filepath.Join(to, "second")); err == nil || !strings.Contains(err.Error(), "another command uses the credential files now, or writes the hostname key: run this command again later; nothing was written") {
		t.Errorf("beside another export: %v", err)
	}
	if out, err := privacyRun(t, p.settings(false, modeFull), nil, "status"); !errors.Is(err, errNotCollecting) {
		t.Errorf("status beside an export: %v, %s", err, out)
	}
	release()
	held, size := false, int64(-1)
	newKeyFS = func(d *keyDir) fsutil.LinkFS {
		return badDisk{keyDir: d, made: func(f fsutil.File) {
			held = !lockelsewhere.Free(t, p.dir, statedir.PrivacyLock)
			if st, err := f.Stat(); err == nil {
				size = st.Size()
			}
		}}
	}
	if _, err := exportTo(t, p.settings(false, ""), filepath.Join(to, "held")); err != nil || !held || size != 0 {
		t.Errorf("%v, the lock is held: %t, %d bytes", err, held, size)
	}
	if !lockelsewhere.Free(t, p.dir, statedir.PrivacyLock) {
		t.Error("the lock is still held")
	}
}

// exportToFile runs "privacy export --out -" with f as standard output.
func exportToFile(t *testing.T, env map[string]string, f *os.File) (told string, err error) {
	t.Helper()
	var errb bytes.Buffer
	err = privacyCmd(context.Background(), []string{"export", "--out", "-"}, mustNotRead{t}, f, &errb, envOf(env))
	noSecret(t, env[envStateDir], errb.String(), err)
	return errb.String(), err
}

// TestExportToStandardOutput: into a pipe the key comes whole and alone. A file that
// the shell made can be read by others, so it gets nothing.
func TestExportToStandardOutput(t *testing.T) {
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	env := p.settings(false, "")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	told, err := exportToFile(t, env, w)
	_ = w.Close()
	got, rerr := io.ReadAll(r)
	if err := errors.Join(err, rerr, r.Close()); err != nil || string(got) != key.Text()+"\n" {
		t.Errorf("%v, %d bytes", err, len(got))
	}
	if !strings.Contains(told, "Key id: "+key.ID()+" ") || strings.Contains(told, "< FILE") || !strings.Contains(told, "2. Stop the service there and run, with the key from your vault on standard input,") || !strings.Contains(told, "4. Delete every file with the key that was made on the way.") {
		t.Error(told)
	}
	// It cannot know whether the command behind the pipe made a file: it must not say so.
	if strings.Contains(told, "was written") || !strings.HasPrefix(told, "The hostname key was sent to standard output.\n") || !strings.Contains(told, "this command cannot see if the command behind the pipe made a file or refused to") {
		t.Errorf("the text says more than the command knows: %s", told)
	}

	file := filepath.Join(t.TempDir(), "key")
	f, err := os.Create(file) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exportToFile(t, env, f); err == nil || !strings.Contains(err.Error(), "use --out FILE, which makes a file for you alone") {
		t.Errorf("%v", err)
	}
	if err := f.Close(); err != nil || contentOf(t, file) != "" {
		t.Errorf("the file has the key, %v", err)
	}

	// Nobody reads the pipe any more.
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if told, err := exportToFile(t, env, w); err == nil || !strings.Contains(err.Error(), "was not written to standard output, or only a part of it") || told != "" {
		t.Errorf("%v, %s", err, told)
	}
	_ = w.Close()

	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exportToFile(t, env, null); err != nil {
		t.Errorf("%s is no terminal: %v", os.DevNull, err)
	}
	_ = null.Close()
}

// TestTheProgramChecksItsStandardOutput: through run, with what main gives it.
func TestTheProgramChecksItsStandardOutput(t *testing.T) {
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	env := envOf(p.settings(false, ""))
	var errb bytes.Buffer
	export := func(stdout *os.File, out string) int {
		errb.Reset()
		return run(context.Background(), []string{"privacy", "export", "--out", out}, stdout, &errb, env)
	}
	at, file := filepath.Join(t.TempDir(), "stdout"), filepath.Join(t.TempDir(), "key")
	f, err := os.Create(at) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	if code := export(f, "-"); code != 1 || contentOf(t, at) != "" || !strings.Contains(errb.String(), "standard output is a file") {
		t.Errorf("--out -: exit %d: %s", code, errb.String())
	}
	if code := export(f, file); code != 0 || contentOf(t, file) != key.Text()+"\n" || keyText.MatchString(contentOf(t, at)) {
		t.Errorf("--out FILE: exit %d: %s", code, errb.String())
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// Nobody can tell what it was.
	if !onScreen(f) {
		t.Error("a standard output that cannot be looked at is no screen")
	}
	if code := export(f, "-"); code != 1 || !strings.Contains(errb.String(), "standard output cannot be used; nothing was written") {
		t.Errorf("closed: exit %d: %s", code, errb.String())
	}
}

// TestExportsAtTheSameTime: one of them writes the file, the others find it there, and
// nobody says that something is left.
func TestExportsAtTheSameTime(t *testing.T) {
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	for range 5 {
		to := t.TempDir()
		file := filepath.Join(to, "key")
		var all []*bytes.Buffer
		var cmds []*exec.Cmd
		for range 4 {
			cmd, out := runElsewhere(t, p.dir, nil, "export", "--out", file)
			all, cmds = append(all, out), append(cmds, cmd)
		}
		wrote := 0
		for i, cmd := range cmds {
			if cmd.Wait() == nil {
				wrote++
			} else if !strings.Contains(all[i].String(), "it is never overwritten") {
				t.Errorf("%s", all[i])
			}
		}
		if files := contentsOf(t, to); wrote != 1 || len(files) != 1 || files["key"] != key.Text()+"\n" {
			t.Errorf("%d wrote it, %d files", wrote, len(files))
		}
	}
	// One of another collector is not kept out by the lock. A file that is gone
	// already is not one that is left.
	d, err := openKeyDir(filepath.Join(t.TempDir(), "key"), p.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.close() }()
	if err := d.Remove("gone"); err != nil {
		t.Errorf("gone already: %v", err)
	}
	was := newKeyFS
	t.Cleanup(func() { newKeyFS = was })
	newKeyFS = func(d *keyDir) fsutil.LinkFS {
		return badDisk{keyDir: d, made: func(fsutil.File) {
			if err := d.removeTemps(); err != nil {
				t.Error(err)
			}
		}}
	}
	if err := d.write("x"); err == nil || d.linked || errors.Is(err, errKeyLeft) {
		t.Errorf("%v", err)
	}
}

// TestExportUsage: there is no way to show the key, and a mistake repeats nothing.
func TestExportUsage(t *testing.T) {
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	for _, args := range [][]string{
		{"export"},
		{"export", "--out"},
		{"export", "--out", ""},
		{"export", "--out="},
		{"export", "--show"},
		{"export", "--out", "-", key.Text()},
		{"export", "--key-file", "-", "--out", "-"},
		{"status", "--key"},
		{"status", "x"},
		{"status", "--out", "-"},
	} {
		out, err := privacyRun(t, p.settings(false, ""), nil, args...)
		if err == nil || !strings.Contains(err.Error(), "usage: privacy "+args[0]) || out != "" {
			t.Errorf("%d arguments of %s: %v", len(args), args[0], err)
		}
	}
	for _, want := range []string{
		"privacy export --out FILE|-", "readable for you only; it must not exist:\n                          an existing file or directory is refused, never replaced,\n                          and nothing is written", "cannot see whether the command behind the\n                          pipe made a file or refused to", "privacy status",
		"Before init,\nrotate and disable stop the service and every other command of the collector. The\nservice can go on during export and status.",
		"A terminal, a file or a socket as standard\n                          output is refused. Through docker, kubectl, ssh or\n                          PowerShell this command sees only a pipe",
		"It ends with an error when\nnothing would be collected, or when that cannot be told",
	} {
		if !strings.Contains(privacyUsage, want) {
			t.Errorf("the help does not say %q", want)
		}
	}
	// Through the program: the key does not come with the last error or the log.
	var out, errb bytes.Buffer
	env := envOf(p.settings(false, ""))
	if code := run(context.Background(), []string{"privacy", "export", "--out", filepath.Join(t.TempDir(), "key")}, &out, &errb, env); code != 0 || keyText.MatchString(out.String()+errb.String()) {
		t.Errorf("exit %d", code)
	}
}

// TestStatusSaysWhatTheServiceSays: status with the settings of the service and
// without them, against what the service itself does with its own settings. An answer
// is right, or it is "cannot be told", and exit 0 is only for a service that collects.
func TestStatusSaysWhatTheServiceSays(t *testing.T) {
	a, b := privacy.NewKey(), privacy.NewKey()
	states := []storedKeys{noFile, {}, {key: a.Text()}, {key: b.Text()}, {key: b.Text(), previous: a.Text()}, {previous: a.Text()}, {key: "x"}}
	const loadFirst = "Mode: cannot be told: the setting MEISCOPE_PRIVACY_MODE is not visible here. Load the settings of the service first (docs/install.md)\nIf they are loaded and it is not among them: "
	p := newTwoPlaces(t)
	t.Cleanup(func() { metadataOnlyOffered = false })
	answers := map[string]int{}
	check := func(name string, service map[string]string) {
		t.Helper()
		policy, reason := modeToCollect(context.Background(), envOf(service), true)
		does := "full, host names are sent as they are\n"
		switch {
		case reason != nil:
			does = "blocked, nothing is collected or sent\nReason: " + errorText(reason) + "\n"
		case policy.Epoch() != privacy.ClearEpoch:
			does = "metadata-only, host names are sent as hashes\n"
		}
		for _, loaded := range []bool{true, false} {
			env := service
			if !loaded {
				env = map[string]string{envStateDir: p.dir}
			}
			before := contentsOf(t, p.dir)
			out, err := privacyRun(t, env, nil, "status")
			if !maps.Equal(before, contentsOf(t, p.dir)) {
				t.Errorf("%s: a file was changed", name)
			}
			if err != nil && !errors.Is(err, errNotCollecting) || err == nil && reason != nil {
				t.Errorf("%s, loaded %t: %v, the service: %v", name, loaded, err, reason)
			}
			condition, unknown := strings.CutPrefix(out, loadFirst)
			switch {
			case unknown:
				answers["cannot be told"]++
				if err == nil || env[envPrivacyMode] != "" {
					t.Errorf("%s, loaded %t: %v: %s", name, loaded, err, out)
				}
				if loaded && !strings.HasPrefix(condition, does) { // the setting is really not there
					t.Errorf("%s: want %s%s", name, does, out)
				}
			case strings.HasPrefix(out, "Mode: blocked, nothing is collected or sent\nReason: "):
				answers["blocked"]++
				if err == nil || reason == nil || env[envPrivacyMode] != "" && !strings.HasPrefix(out, "Mode: "+does) {
					t.Errorf("%s, loaded %t: %v: %s\nthe service: %v", name, loaded, err, out, reason)
				}
			default:
				answers["collects"]++
				if err != nil || !strings.HasPrefix(out, "Mode: "+does) {
					t.Errorf("%s, loaded %t: %v: %s\nwant %s", name, loaded, err, out, does)
				}
			}
		}
	}
	for _, mark := range []string{"", a.ID(), "damaged"} {
		setMark(t, p.dir, strings.TrimSuffix(mark, "damaged"))
		if mark == "damaged" {
			pem := filepath.Join(p.dir, "identity.pem")
			if err := os.WriteFile(pem, []byte(contentOf(t, pem)+"-----BEGIN MEISCOPE METADATA-ONLY MODE-----\n"), 0o600); err != nil { //nolint:gosec // a file of the test
				t.Fatal(err)
			}
			if out, _ := privacyRun(t, p.settings(false, modeFull), nil, "status"); !strings.Contains(out, "\nMark in identity.pem: cannot be read\n") {
				t.Error(out)
			}
		}
		for n, state := range states {
			state.keep(t, p.dir)
			for m := -1; m < len(states); m++ {
				if m >= 0 {
					states[m].keep(t, p.other)
				}
				for _, offered := range []bool{false, true} {
					metadataOnlyOffered = offered
					for _, setting := range []string{"", modeFull, " " + modeMetadataOnly + " ", "zz-marker"} {
						check(fmt.Sprintf("offered %t, setting %q, mark %q, state directory %d, named %d", offered, setting, mark, n, m), p.settings(m >= 0, setting))
					}
				}
			}
		}
	}
	for _, answer := range []string{"cannot be told", "blocked", "collects"} {
		if answers[answer] < 20 {
			t.Errorf("%q came %d times, so this shows little", answer, answers[answer])
		}
	}
}

// TestStatusWithoutTheSettings: a service whose settings alone block it, or make it
// hash, and a person who starts status without them.
func TestStatusWithoutTheSettings(t *testing.T) {
	offerMode(t)
	const load = "Load the settings of the service first"
	p := newTwoPlaces(t)
	plainSudo := p.settings(false, "")
	if out, err := privacyRun(t, plainSudo, nil, "status"); err == nil || !strings.HasPrefix(out, "Mode: cannot be told") || !strings.Contains(out, load) {
		t.Errorf("no mark: %v: %s", err, out)
	}
	if out, err := privacyRun(t, p.settings(false, " full "), nil, "status"); err != nil || !strings.HasPrefix(out, "Mode: full, ") || !strings.Contains(out, "\nSetting MEISCOPE_PRIVACY_MODE: full\n") {
		t.Errorf("no mark, the setting says so: %v: %s", err, out)
	}
	key, half := privacy.NewKey(), privacy.NewKey()
	setMark(t, p.dir, key.ID())
	// Not "add the setting": that would not help in a version without the mode.
	metadataOnlyOffered = false
	if out, err := privacyRun(t, plainSudo, nil, "status"); err == nil || !strings.HasPrefix(out, "Mode: blocked, nothing is collected or sent\nReason: "+errModeNotOffered.Error()+"\n") {
		t.Errorf("a mark in this version: %v: %s", err, out)
	}
	metadataOnlyOffered = true
	storedKeys{key: half.Text(), previous: key.Text()}.keep(t, p.dir)
	storedKeys{key: key.Text()}.keep(t, p.other)
	if out, err := privacyRun(t, plainSudo, nil, "status"); err == nil || !strings.HasPrefix(out, "Mode: cannot be told") || strings.Contains(out, "privacy rotate") {
		t.Errorf("half of a rotation: %v: %s", err, out)
	}
}

// TestTheDayOfTheMark: in every zone but UTC one of the two is another day.
func TestTheDayOfTheMark(t *testing.T) {
	for _, at := range []string{"2026-12-27T00:01:00Z", "2026-12-27T23:59:00Z"} {
		since, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		for _, hours := range []int{-12, 0, 14} {
			if got := dayOf(since.In(time.FixedZone("", hours*3600))); got != "2026-12-27" {
				t.Errorf("%s, %d hours: %s", at, hours, got)
			}
		}
	}
}

// TestStatusShowsBothPlaces: the ids and the dates, and no key.
func TestStatusShowsBothPlaces(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	a, b := privacy.NewKey(), privacy.NewKey()
	setMark(t, p.dir, a.ID())
	storedKeys{key: a.Text(), previous: b.Text()}.keep(t, p.other)
	out, err := privacyRun(t, p.settings(true, modeMetadataOnly), nil, "status")
	want := "Mode: metadata-only, host names are sent as hashes\n" +
		"Mark in identity.pem: key id " + a.ID() + ", since 2026-12-27\n" +
		"Setting MEISCOPE_PRIVACY_MODE: metadata_only\n" +
		"Credential file that the settings name: key id " + a.ID() + ", previous key id " + b.ID() + " (only for looking up old names)\n" +
		"Credential file in the state directory: there is none\n" +
		"The service reads its mode once, when it starts. What it does now: GET /status\n"
	if err != nil || out != want {
		t.Errorf("%v\n%s\nwant\n%s", err, out, want)
	}
	for line, keys := range map[string]storedKeys{
		"no hostname key, no previous key":                 {},
		"a damaged hostname key, no previous key":          {key: "x"},
		"no hostname key, a damaged previous key":          {previous: "x"},
		"key id " + b.ID() + ", previous key id " + a.ID(): {key: b.Text(), previous: a.Text()},
	} {
		keys.keep(t, p.dir)
		if out, _ := privacyRun(t, p.settings(true, modeMetadataOnly), nil, "status"); !strings.Contains(out, "\nCredential file in the state directory: "+line) {
			t.Errorf("%q is missing: %s", line, out)
		}
	}
	storeCredentials(t, p.dir, fmt.Sprintf(`{"hostname_key":%q,"#vault-names":"zz-marker"}`, b.Text()))
	if out, _ := privacyRun(t, p.settings(true, modeMetadataOnly), nil, "status"); !strings.Contains(out, "\nCredential file in the state directory: key id "+b.ID()+", no previous key\n") {
		t.Errorf("a damaged list of vault names: %s", out)
	}
	if err := os.WriteFile(filesIn(p.dir).Path, []byte("zz-marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := privacyRun(t, p.settings(true, modeMetadataOnly), nil, "status"); err != nil || !strings.Contains(out, "in the state directory: cannot be read\n") {
		t.Errorf("%v: %s", err, out)
	}
	fixture := newEnrolledFixture(t, clock.System{}, 0)
	out, err = privacyRun(t, map[string]string{envStateDir: fixture.dir}, nil, "status")
	if err == nil || !strings.HasPrefix(out, "Mode: cannot be told") || !strings.Contains(out, "\nMark in identity.pem: none\nSetting MEISCOPE_PRIVACY_MODE: not visible here\n") || strings.Contains(out, "settings name") {
		t.Errorf("%v: %s", err, out)
	}
	if _, err := privacyRun(t, map[string]string{envStateDir: t.TempDir()}, nil, "status"); err == nil || !strings.Contains(err.Error(), "is not enrolled") {
		t.Errorf("not enrolled: %v", err)
	}
}

// TestExportWithALockThatCannotBeTaken: when the lock that keeps two exports apart
// cannot be taken for a reason other than another holder, nothing is written and the
// error says so. The key must not go out without the lock.
func TestExportWithALockThatCannotBeTaken(t *testing.T) {
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	if err := os.Mkdir(filepath.Join(p.dir, statedir.CredentialsLock), 0o700); err != nil { // a name that cannot be opened as a lock
		t.Fatal(err)
	}
	to := t.TempDir()
	file := filepath.Join(to, "key")
	inState := contentsOf(t, p.dir)
	out, err := exportTo(t, p.settings(false, ""), file)
	if err == nil || !strings.Contains(err.Error(), "a lock in the state directory cannot be taken; nothing was written") || out != "" {
		t.Errorf("%v, %q", err, out)
	}
	if _, serr := os.Lstat(file); !errors.Is(serr, fs.ErrNotExist) || len(contentsOf(t, to)) != 0 {
		t.Errorf("something was written: %v", serr)
	}
	if !maps.Equal(inState, contentsOf(t, p.dir)) {
		t.Error("the state directory was changed")
	}
}
