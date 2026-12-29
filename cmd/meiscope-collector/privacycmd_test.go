package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
)

// mustNotRead is a standard input that nobody may read.
type mustNotRead struct{ t *testing.T }

func (r mustNotRead) Read([]byte) (int, error) {
	r.t.Error("standard input was read")
	return 0, io.EOF
}

// setUp runs "privacy init" in dir. A nil stdin must not be read.
func setUp(t *testing.T, env map[string]string, stdin io.Reader, args ...string) (stdout string, err error) {
	t.Helper()
	return privacyRun(t, env, stdin, append([]string{"init"}, args...)...)
}

// privacyRun runs "privacy" with args, as setUp.
func privacyRun(t *testing.T, env map[string]string, stdin io.Reader, args ...string) (stdout string, err error) {
	t.Helper()
	stdout, _, err = privacyRunBoth(t, env, stdin, args...)
	return stdout, err
}

// privacyRunBoth is privacyRun with what the command wrote to standard error.
func privacyRunBoth(t *testing.T, env map[string]string, stdin io.Reader, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	if stdin == nil {
		stdin = mustNotRead{t}
	}
	var out, errb bytes.Buffer
	err = privacyCmd(context.Background(), args, stdin, &out, &errb, envOf(env))
	noSecret(t, env[envStateDir], out.String()+errb.String(), err)
	return out.String(), errb.String(), err
}

// keyText finds a key, and the beginning of one.
var keyText = regexp.MustCompile(privacy.KeyPrefix + `[a-z2-7]{8}`)

// noSecret fails when a text of the command has a path, a key or a name in it.
func noSecret(t *testing.T, dir, out string, err error) {
	t.Helper()
	text := out
	if err != nil {
		text += err.Error()
	}
	for _, bad := range []string{dir, filepath.Dir(dir), "zz-marker", "core.example", "127.0.0.1"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q is in the text: %s", bad, text)
		}
	}
	if keyText.MatchString(text) {
		t.Error("a key, or a part of one, is in the text")
	}
	if err != nil && strings.Contains(err.Error(), notShown) {
		t.Errorf("the error says nothing: %v", err)
	}
}

// contentsOf is the content of every file in dir but the locks. A directory has
// none here: on Windows its time in the listing can change a moment later.
func contentsOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]string{}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		if e.IsDir() {
			all[e.Name()] = "a directory"
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // a file of the test
		if err != nil {
			t.Fatal(err)
		}
		all[e.Name()] = string(b)
	}
	return all
}

func filesIn(dir string) credential.FileSource {
	return credential.FileSource{Path: filepath.Join(dir, credential.DefaultFile), IdentityPath: filepath.Join(dir, credential.DefaultKeyFile)}
}

// storedKey is the hostname key in dir, or the zero Key.
func storedKey(t *testing.T, dir string) privacy.Key {
	t.Helper()
	text, err := filesIn(dir).Get(context.Background(), credential.RefHostnameKey)
	if errors.Is(err, credential.ErrNoFile) || errors.Is(err, credential.ErrNotFound) {
		return privacy.Key{}
	}
	if err != nil {
		t.Fatal(err)
	}
	key, err := privacy.ParseKey(text.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func markIn(t *testing.T, dir string) string {
	t.Helper()
	m, _, err := identity.ReadMark(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m.KeyID
}

// TestPrivacyInitIsNotOffered: while the switch is off the command changes
// nothing, does not even take a lock, and does not ask for a key.
func TestPrivacyInitIsNotOffered(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	before := listing(t, dir)
	for _, args := range [][]string{nil, {"--key-file", "-"}} {
		if _, err := setUp(t, map[string]string{envStateDir: dir}, nil, args...); !errors.Is(err, errModeNotOffered) || !strings.Contains(err.Error(), "not available in this version") || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%q: %v", args, err)
		}
	}
	if after := listing(t, dir); after != before {
		t.Errorf("files were changed:\n%s\n%s", before, after)
	}
	// The same as a person runs it.
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"privacy", "init"}, &out, &errb, envOf(map[string]string{envStateDir: dir})); code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "not available in this version") {
		t.Errorf("code %d, %s%s", code, out.String(), errb.String())
	}
}

// TestPrivacyInit: afterwards the collector is in the mode, with a key of its
// own, and everything else is as it was.
func TestPrivacyInit(t *testing.T) {
	offerMode(t)
	f := newEnrolledFixture(t, clock.System{}, 0)
	src := filesIn(f.dir)
	if err := errors.Join(credential.InitIdentity(src.IdentityPath), src.Set("api_token", "one"), src.Set(credential.RefBufferKey, "two")); err != nil {
		t.Fatal(err)
	}
	before := contentsOf(t, f.dir)
	env := map[string]string{envStateDir: f.dir}
	out, err := setUp(t, env, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := storedKey(t, f.dir)
	if !key.Valid() || markIn(t, f.dir) != key.ID() {
		t.Fatalf("mark %q, key %q", markIn(t, f.dir), key.ID())
	}
	for _, want := range []string{key.ID(), "MEISCOPE_PRIVACY_MODE=metadata_only\n", "Back up the key", "Start the service", "Certificates are still sent as they are"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in: %s", want, out)
		}
	}
	env[envPrivacyMode] = modeMetadataOnly
	if p, err := modeToCollect(context.Background(), envOf(env), true); err != nil || p.KeyID() != key.ID() {
		t.Errorf("the service: %v, %v", p.KeyID(), err)
	}
	for ref, want := range map[string]string{"api_token": "one", credential.RefBufferKey: "two"} {
		if v, err := src.Get(context.Background(), ref); err != nil || v.Reveal() != want {
			t.Errorf("%s: %v", ref, err)
		}
	}
	after := contentsOf(t, f.dir)
	if !strings.HasPrefix(after["identity.pem"], before["identity.pem"]) {
		t.Error("identity.pem: more than the mark was changed")
	}
	written := after[credential.DefaultFile]
	for _, m := range []map[string]string{before, after} {
		delete(m, "identity.pem")
		delete(m, credential.DefaultFile)
	}
	if !maps.Equal(before, after) {
		t.Error("another file was changed")
	}
	onlyLocks(t, f.dir, statedir.PrivacyLock, statedir.IdentityLock, statedir.CredentialsLock)
	for _, name := range []string{statedir.PrivacyLock, statedir.IdentityLock, statedir.CredentialsLock} {
		if !lockelsewhere.Free(t, f.dir, name) {
			t.Errorf("%s is still held", name)
		}
	}
	// Once more: nothing new, but written again, because the first time may not
	// have reached the disk.
	m, _, _ := identity.ReadMark(f.dir)
	if _, err := setUp(t, env, nil); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := identity.ReadMark(f.dir); again != m || storedKey(t, f.dir).ID() != key.ID() {
		t.Errorf("the second time: %+v, before %+v", again, m)
	}
	if contentsOf(t, f.dir)[credential.DefaultFile] == written { // encrypted anew each time
		t.Error("the key was not written again")
	}
}

// TestPrivacyInitWhichKey goes through what can be there and what can be given.
// A key is never replaced, and none is made for a mark that has lost its key. A
// refusal changes nothing.
func TestPrivacyInitWhichKey(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	a, b := privacy.NewKey(), privacy.NewKey()
	src := filesIn(dir)
	for name, c := range map[string]struct {
		mark   string
		stored string // the key; "key file" is one without a credential file, "-" is a file with other credentials only
		given  string // on standard input
		want   string // the id of the key afterwards; "new" for one of its own
		err    string
	}{
		"nothing there":                    {"", "", "", "new", ""},
		"other credentials":                {"", "-", "", "new", ""},
		"given":                            {"", "", a.Text(), a.ID(), ""},
		"given, with a line end":           {"", "-", a.Text() + "\r\n", a.ID(), ""},
		"a key file only":                  {"", "key file", "", "new", ""},
		"a key file only, given":           {"", "key file", a.Text(), a.ID(), ""},
		"stored":                           {"", a.Text(), "", a.ID(), ""},
		"stored and given":                 {"", a.Text(), a.Text(), a.ID(), ""},
		"stored, another given":            {"", a.Text(), b.Text(), "", "has another hostname key already"},
		"mark, stored":                     {a.ID(), a.Text(), "", a.ID(), ""},
		"mark, no file":                    {a.ID(), "", "", "", "its key is gone"},
		"mark, no key in the file":         {a.ID(), "-", "", "", "its key is gone"},
		"mark, no file, given":             {a.ID(), "", a.Text(), a.ID(), ""},
		"mark, no key in the file, given":  {a.ID(), "-", a.Text(), a.ID(), ""},
		"mark, no file, another given":     {a.ID(), "", b.Text(), "", "not the hostname key that this collector was set up with"},
		"mark, another stored":             {a.ID(), b.Text(), "", "", "not the hostname key that this collector was set up with"},
		"mark, another stored, right one":  {a.ID(), b.Text(), a.Text(), "", "has another hostname key already"},
		"damaged mark":                     {"x", a.Text(), "", "", "is damaged"},
		"damaged key in the file":          {"", a.Text() + "x", "", "", "not a hostname key"},
		"given: a passphrase":              {"", "", "zz-marker", "", "not a hostname key"},
		"given: a copy that was cut short": {"", "", a.Text()[:40], "", "not a hostname key"},
		"given: nothing":                   {"", "", "\n", "", "not a hostname key"},
		"given: a key anybody can guess":   {"", "", weakKeyText, "", "not usable"},
	} {
		if err := errors.Join(remove(src.Path), remove(src.IdentityPath)); err != nil {
			t.Fatal(err)
		}
		setMark(t, dir, c.mark)
		switch c.stored {
		case "":
		case "key file": // as "credential init" leaves it
			if err := credential.InitIdentity(src.IdentityPath); err != nil {
				t.Fatal(err)
			}
		case "-":
			storeHostnameKey(t, dir, "")
		default:
			storeHostnameKey(t, dir, c.stored)
		}
		before := contentsOf(t, dir)
		var stdin io.Reader
		var args []string
		if c.given != "" {
			stdin, args = strings.NewReader(c.given), []string{"--key-file", "-"}
		}
		_, err := setUp(t, map[string]string{envStateDir: dir}, stdin, args...)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v", name, err)
			}
			if !maps.Equal(before, contentsOf(t, dir)) {
				t.Errorf("%s: a file was changed", name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		id := storedKey(t, dir).ID()
		if c.want == "new" {
			if id == "" || id == a.ID() || id == b.ID() {
				t.Errorf("%s: key %q", name, id)
			}
			c.want = id
		}
		if id != c.want || markIn(t, dir) != c.want {
			t.Errorf("%s: key %s, mark %s, want %s", name, id, markIn(t, dir), c.want)
		}
	}
}

// weakKeyText is the published key of the test vectors in the form of a key.
const weakKeyText = "mck1:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp7exonle" //nolint:gosec // published, and refused

func remove(path string) error {
	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// TestPrivacyInitKeepsTheOthersFromAVault: names that come from a vault stay, and
// a damaged list of them stops the command: the service could not read its key.
func TestPrivacyInitKeepsTheOthersFromAVault(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	src := filesIn(dir)
	if err := errors.Join(credential.InitIdentity(src.IdentityPath), src.Set("api_token", "one"),
		src.WithLock(context.Background(), false, func(l *credential.Locked) error { return l.SetVaultNames([]string{"from_vault"}) })); err != nil {
		t.Fatal(err)
	}
	if _, err := setUp(t, map[string]string{envStateDir: dir}, nil); err != nil {
		t.Fatal(err)
	}
	if c, err := src.Contents(); err != nil || fmt.Sprint(c.VaultNames, c.Refs()) != "[from_vault] [api_token hostname_key]" {
		t.Errorf("%v %v, %v", c.VaultNames, c.Refs(), err)
	}
	setMark(t, dir, "")
	storeCredentials(t, dir, `{"api_token":"x","#vault-names":"zz-marker"}`)
	before := contentsOf(t, dir)
	if _, err := setUp(t, map[string]string{envStateDir: dir}, nil); !errors.Is(err, credential.ErrVaultNames) || !strings.Contains(err.Error(), "the list of names that come from the vault is damaged") {
		t.Errorf("a damaged list: %v", err)
	}
	if !maps.Equal(before, contentsOf(t, dir)) {
		t.Error("a damaged list: a file was changed")
	}
}

// TestPrivacyInitWithTheSettingsOfTheCredentialFile: the key goes where the
// service will look, and the text says so.
func TestPrivacyInitWithTheSettingsOfTheCredentialFile(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	other := filepath.Join(t.TempDir(), "zz-marker")
	src := filesIn(other)
	env := map[string]string{envStateDir: dir, envCredentialFile: src.Path, envCredentialKey: src.IdentityPath}
	out, err := setUp(t, env, nil)
	if err != nil {
		t.Fatal(err)
	}
	if storedKey(t, other).ID() != markIn(t, dir) || storedKey(t, dir).Valid() || !strings.Contains(out, "the files named by MEISCOPE_CREDENTIAL_FILE") {
		t.Errorf("the key is not there: %s", out)
	}
	env[envPrivacyMode] = modeMetadataOnly
	if _, err := modeToCollect(context.Background(), envOf(env), true); err != nil {
		t.Error(err)
	}
	delete(env, envCredentialKey)
	if _, err := setUp(t, env, nil); err == nil || !strings.Contains(err.Error(), "or neither") {
		t.Errorf("one setting: %v", err)
	}
}

// TestPrivacyInitRefuses: what cannot work is refused with a text that says what
// to do, and a host without a collector gets no file.
func TestPrivacyInitRefuses(t *testing.T) {
	offerMode(t)
	empty := t.TempDir()
	for _, dir := range []string{empty, filepath.Join(empty, "none")} {
		if _, err := setUp(t, map[string]string{envStateDir: dir}, nil, "--key-file", "-"); err == nil || !strings.Contains(err.Error(), "run enrol first") {
			t.Errorf("not enrolled: %v", err)
		}
	}
	if left := listing(t, empty); left != "" {
		t.Errorf("a file was made: %s", left)
	}
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	env := map[string]string{envStateDir: dir}
	before := listing(t, dir)
	typed := privacy.NewKey().Text()
	for _, args := range [][]string{{typed}, {"--key-file", typed}, {"--key-file=" + typed}, {"--" + typed}, {"--key-file", "-", typed}, {"--key-file", "/zz-marker/key"}, {"--key-file"}, {"--key-file="}, {"--key-file", ""}} {
		if _, err := setUp(t, env, nil, args...); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%d arguments: %v", len(args), err)
		}
	}
	for _, args := range [][]string{nil, {typed}, {"zz-marker"}} {
		err := privacyCmd(context.Background(), args, mustNotRead{t}, io.Discard, io.Discard, envOf(env))
		noSecret(t, dir, "", err)
		if err == nil || !strings.Contains(err.Error(), "usage: privacy init, privacy rotate, privacy export, privacy status, privacy disable or privacy lookup") {
			t.Errorf("%v", err)
		}
	}
	if after := listing(t, dir); after != before {
		t.Errorf("files were changed:\n%s\n%s", before, after)
	}
	// An identity that is not whole: nothing is stored for it.
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("zz-marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := setUp(t, env, nil); err == nil || !strings.Contains(err.Error(), "the identity in the state directory cannot be used") {
		t.Errorf("a damaged identity: %v", err)
	}
	if storedKey(t, dir).Valid() || markIn(t, dir) != "" {
		t.Error("something was stored")
	}
}

// TestPrivacyInitNeedsTheServiceStopped: beside the service, or a command that
// collects, nothing is changed, and the text says what to stop.
func TestPrivacyInitNeedsTheServiceStopped(t *testing.T) {
	offerMode(t)
	was := setupWait
	setupWait = 100 * time.Millisecond
	t.Cleanup(func() { setupWait = was })
	f := newEnrolledFixture(t, clock.System{}, 0)
	env := map[string]string{envStateDir: f.dir}
	release := lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Shared)
	before := contentsOf(t, f.dir)
	if _, err := setUp(t, env, nil); !errors.Is(err, statedir.ErrLocked) || !strings.Contains(err.Error(), "stop the service first") {
		t.Errorf("beside the service: %v", err)
	}
	if !maps.Equal(before, contentsOf(t, f.dir)) {
		t.Error("a file was changed")
	}
	release()
	if _, err := setUp(t, env, nil); err != nil {
		t.Errorf("after it: %v", err)
	}
}

// TestPrivacyInitLooksAgainUnderTheLock: what another command does while this one
// waits counts. Here it sets the mark for a key that is not there.
func TestPrivacyInitLooksAgainUnderTheLock(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	release := lockelsewhere.Hold(t, dir, statedir.PrivacyLock, statedir.Exclusive)
	ended := make(chan error, 1)
	go func() {
		ended <- privacyCmd(context.Background(), []string{"init"}, mustNotRead{t}, io.Discard, io.Discard, envOf(map[string]string{envStateDir: dir}))
	}()
	time.Sleep(300 * time.Millisecond) // it waits; if it does not yet, nothing is wrong
	setMark(t, dir, privacy.NewKey().ID())
	release()
	if err := <-ended; err == nil || !strings.Contains(err.Error(), "its key is gone") {
		t.Errorf("%v", err)
	}
	if storedKey(t, dir).Valid() {
		t.Error("a key was made for a mark that has another one")
	}
}

const (
	envElsewhere     = "TEST_PRIVACY_DIR"
	envElsewhereArgs = "TEST_PRIVACY_ARGS"
)

// runElsewhere starts "privacy" with args for dir in another process, with settings.
func runElsewhere(t *testing.T, dir string, settings map[string]string, args ...string) (cmd *exec.Cmd, out *bytes.Buffer) {
	t.Helper()
	out = &bytes.Buffer{}
	cmd = exec.Command(os.Args[0], "-test.run=^TestPrivacyElsewhere$", "-test.count=1") //nolint:gosec // the test program itself
	cmd.Env = append(os.Environ(), envElsewhere+"="+dir, envElsewhereArgs+"="+strings.Join(args, " "), envCredentialFile+"="+settings[envCredentialFile], envCredentialKey+"="+settings[envCredentialKey])
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, out
}

// TestPrivacyElsewhere is the other process of runElsewhere, and nothing by
// itself.
func TestPrivacyElsewhere(t *testing.T) {
	dir := os.Getenv(envElsewhere)
	if dir == "" {
		return
	}
	offerMode(t)
	env := map[string]string{envStateDir: dir, envCredentialFile: os.Getenv(envCredentialFile), envCredentialKey: os.Getenv(envCredentialKey)}
	if _, err := privacyRun(t, env, nil, strings.Fields(os.Getenv(envElsewhereArgs))...); err != nil {
		t.Fatal(err)
	}
}

// keyWithoutMarkIn stops "privacy init" between its two steps: another process
// holds the lock for the mark. It returns the key that is stored by then, in the
// directory that settings name or else in dir.
func keyWithoutMarkIn(t *testing.T, dir string, settings map[string]string) (key privacy.Key, cmd *exec.Cmd, out *bytes.Buffer, release func()) {
	t.Helper()
	release = lockelsewhere.Hold(t, dir, statedir.IdentityLock, statedir.Exclusive)
	cmd, out = runElsewhere(t, dir, settings, "init")
	place := dir
	if f := settings[envCredentialFile]; f != "" {
		place = filepath.Dir(f)
	}
	eventually(t, "the key is stored", func() bool {
		if _, err := os.Lstat(filepath.Join(place, credential.DefaultFile)); err != nil {
			return false
		}
		key = storedKey(t, place)
		return key.Valid()
	})
	if id := markIn(t, dir); id != "" {
		t.Fatalf("the mark is there before its lock was free: %s", id)
	}
	return key, cmd, out, release
}

// TestTheKeyComesBeforeTheMark: and while the command waits to set the mark it
// holds nobody up who changes a credential, but everybody who collects.
func TestTheKeyComesBeforeTheMark(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	key, cmd, out, release := keyWithoutMarkIn(t, dir, nil)
	eventually(t, "the credential file is free", func() bool { return lockelsewhere.Free(t, dir, statedir.CredentialsLock) })
	if lockelsewhere.Free(t, dir, statedir.PrivacyLock) {
		t.Error("something can collect between the two steps")
	}
	release()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if markIn(t, dir) != key.ID() || storedKey(t, dir).ID() != key.ID() {
		t.Errorf("mark %s, key %s, first key %s", markIn(t, dir), storedKey(t, dir).ID(), key.ID())
	}
}

// TestPrivacyInitIsKilled: the command is killed between the key and the mark.
// Nothing is collected from then on, with and without the setting, and the
// command finishes the setup with the same key when it runs again. A person who
// runs it may not have the settings of the service: the key is then in the state
// directory, and the service, which has them, stops all the same.
func TestPrivacyInitIsKilled(t *testing.T) {
	for name, c := range map[string]struct{ command, service bool }{ // who has the settings of the credential file
		"no settings":               {false, false},
		"settings":                  {true, true},
		"settings only the service": {false, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newEnrolledFixture(t, clock.System{}, 0)
			other := filesIn(filepath.Join(t.TempDir(), "other"))
			settings := map[string]string{envCredentialFile: other.Path, envCredentialKey: other.IdentityPath}
			with := func(has bool, mode string) map[string]string {
				env := map[string]string{envStateDir: f.dir, envPrivacyMode: mode}
				if has {
					maps.Copy(env, settings)
				}
				return env
			}
			key, cmd, _, release := keyWithoutMarkIn(t, f.dir, with(c.command, ""))
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			release()
			if markIn(t, f.dir) != "" {
				t.Fatal("the command has ended before it was killed")
			}
			for _, offered := range []bool{false, true} {
				metadataOnlyOffered = offered
				for setting, want := range map[string]string{"": "begun and not finished", modeFull: "begun and not finished", modeMetadataOnly: "not set up for metadata-only mode"} {
					env := with(c.service, setting)
					for name, collect := range collectingWith(t, env, func() { t.Error("a command works") }) {
						if err := collect(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
							t.Errorf("%s with %q, offered %v: %v", name, setting, offered, err)
						}
					}
					if p := modeBeforeCollecting(envOf(env)); p.Valid() {
						t.Errorf("the log shows names with %q", setting)
					}
				}
			}
			offerMode(t)
			if _, err := setUp(t, with(c.service, ""), nil); err != nil {
				t.Fatal(err)
			}
			if p, err := modeToCollect(context.Background(), envOf(with(c.service, modeMetadataOnly)), true); err != nil || p.KeyID() != key.ID() {
				t.Errorf("after the second time: key %q, want %q, %v", p.KeyID(), key.ID(), err)
			}
		})
	}
}

// TestBothPlacesOfTheKeyAreLookedAt: with settings that name another credential
// file, the one in the state directory counts too, also when it cannot be read.
func TestBothPlacesOfTheKeyAreLookedAt(t *testing.T) {
	const unfinished, unknown = "begun and not finished", "nobody can tell"
	key := privacy.NewKey().Text()
	for name, c := range map[string]struct{ named, inState, want string }{
		"nothing":                       {"", "", ""},
		"other credentials":             {`{"a":"b"}`, `{"a":"b"}`, ""},
		"key in the named file":         {`{"hostname_key":"` + key + `"}`, "", unfinished},
		"key in the state directory":    {`{"a":"b"}`, `{"hostname_key":"` + key + `"}`, unfinished},
		"no named file, key":            {"", `{"hostname_key":"` + key + `"}`, unfinished},
		"damaged list, key":             {`{"#vault-names":"x"}`, `{"hostname_key":"` + key + `"}`, unfinished},
		"named file unreadable":         {"x", `{"a":"b"}`, unknown},
		"state directory unreadable":    {`{"a":"b"}`, "x", unknown},
		"no named file, and unreadable": {"", "x", unknown},
	} {
		dir, other := t.TempDir(), t.TempDir()
		for place, content := range map[string]string{other: c.named, dir: c.inState} {
			if content != "" {
				storeCredentials(t, place, content)
			}
		}
		src := filesIn(other)
		err := keyWithoutMark(envOf(map[string]string{envStateDir: dir, envCredentialFile: src.Path, envCredentialKey: src.IdentityPath}))
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if c.want == unknown && (!strings.Contains(err.Error()+errorText(err), dir) && !strings.Contains(err.Error(), other) || !strings.Contains(errorText(err), "was begun on this collector, then run \"meiscope-collector privacy init\" before you start it") || strings.Contains(errorText(err), other)) {
			t.Errorf("%s: %v; in the log: %s", name, err, errorText(err))
		}
	}
}

// causes are the texts of err and of every error in it.
func causes(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error() + "\n"
	switch e := err.(type) { //nolint:errorlint // each error of the chain is looked at by itself
	case interface{ Unwrap() error }:
		text += causes(e.Unwrap())
	case interface{ Unwrap() []error }:
		for _, one := range e.Unwrap() {
			text += causes(one)
		}
	}
	return text
}

// tree is every name below dir, but for the lock that comes before the key.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var names []string
	if err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if filepath.Base(p) != statedir.PrivacyLock {
			names = append(names, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(names, "\n")
}

// TestPrivacyInitSaysWhy: whatever is wrong with the two files has a reason of its
// own in the text and says what to do. The cause names a file, the text does not. A
// refusal makes nothing.
func TestPrivacyInitSaysWhy(t *testing.T) {
	offerMode(t)
	const backup = "from the same backup"
	stored := func(t *testing.T, src credential.FileSource) {
		t.Helper()
		storeHostnameKey(t, filepath.Dir(src.Path), "")
	}
	put := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cut := func(keep func(size int64) int64) func(*testing.T, credential.FileSource) {
		return func(t *testing.T, src credential.FileSource) {
			t.Helper()
			stored(t, src)
			st, err := os.Stat(src.Path)
			if err == nil {
				err = os.Truncate(src.Path, keep(st.Size()))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		spoil func(t *testing.T, src credential.FileSource)
		want  []string
		late  bool // seen only once the lock is there
	}{
		"the key file is lost": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			stored(t, src)
			if err := os.Remove(src.IdentityPath); err != nil {
				t.Fatal(err)
			}
		}, []string{"key file of the credential file does not exist", backup}, false},
		"the key file of another": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			stored(t, src)
			another := t.TempDir()
			storeHostnameKey(t, another, "")
			put(t, src.IdentityPath, contentsOf(t, another)[credential.DefaultKeyFile])
		}, []string{"do not belong together", backup}, false},
		"the key file is no key": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			stored(t, src)
			put(t, src.IdentityPath, "zz-marker")
		}, []string{"not an age identity file", backup}, false},
		"no key, and no credential file": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			put(t, src.IdentityPath, "zz-marker")
		}, []string{"not an age identity file", backup}, false},
		"empty":            {cut(func(int64) int64 { return 0 }), []string{"damaged or not complete", backup}, false},
		"cut at the start": {cut(func(int64) int64 { return 30 }), []string{"damaged or not complete", backup}, false},
		"cut at the end":   {cut(func(n int64) int64 { return n - 1 }), []string{"damaged or not complete", backup}, false},
		"wrong content": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			storeCredentials(t, filepath.Dir(src.Path), `["zz-marker"]`)
		}, []string{"does not hold a reference map", backup}, false},
		"too large": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			put(t, src.Path, strings.Repeat("x", statedir.MaxSetup+1))
		}, []string{"a file of the collector is too large"}, false},
		"a directory in its place": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			if err := os.Mkdir(src.Path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, nil, false},
		"a directory for the lock": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			if err := os.Mkdir(filepath.Join(filepath.Dir(src.Path), statedir.CredentialsLock), 0o700); err != nil {
				t.Fatal(err)
			}
		}, nil, true},
		"no room for the key in the file": {func(t *testing.T, src credential.FileSource) {
			t.Helper()
			size := statedir.MaxSetup / 2
			for range 3 { // the last time the file has 10 bytes less than the limit
				storeCredentials(t, filepath.Dir(src.Path), `{"a":"`+strings.Repeat("x", size)+`"}`)
				st, err := os.Stat(src.Path)
				if err != nil {
					t.Fatal(err)
				}
				size += statedir.MaxSetup - 10 - int(st.Size())
			}
			if _, err := src.Contents(); err != nil {
				t.Fatalf("the file cannot be read before anything is added: %v", err)
			}
		}, []string{"a file of the collector is too large"}, true},
	} {
		for _, elsewhere := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, settings %v", name, elsewhere), func(t *testing.T) {
				dir := newEnrolledFixture(t, clock.System{}, 0).dir
				env := map[string]string{envStateDir: dir}
				src := filesIn(dir)
				if elsewhere {
					src = filesIn(filepath.Join(t.TempDir(), "zz-marker"))
					if err := os.Mkdir(filepath.Dir(src.Path), 0o700); err != nil {
						t.Fatal(err)
					}
					env[envCredentialFile], env[envCredentialKey] = src.Path, src.IdentityPath
				}
				c.spoil(t, src)
				before, beforeState := tree(t, filepath.Dir(src.Path)), tree(t, dir)
				_, err := setUp(t, env, nil)
				if err == nil {
					t.Fatal("it worked")
				}
				for _, want := range append(c.want, "metadata-only mode was not set up. Do not start the service before this command has worked: ") {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("%q is missing: %v", want, err)
					}
				}
				if all := causes(err); !strings.Contains(all, filepath.Dir(src.Path)) && !strings.Contains(all, statedir.CredentialsLock) {
					t.Errorf("no cause names a file, so this shows nothing: %s", causes(err))
				}
				if strings.Contains(err.Error(), statedir.CredentialsLock) {
					t.Errorf("the text names a file: %v", err)
				}
				if markIn(t, dir) != "" {
					t.Error("the mark was set")
				}
				if !c.late && (tree(t, filepath.Dir(src.Path)) != before || tree(t, dir) != beforeState) {
					t.Error("a file was made or removed")
				}
			})
		}
	}
}

// TestPrivacyInitLooksIntoTheStateDirectoryToo: settings name another credential
// file, and the one in the state directory cannot be read. It may hold the key that
// an earlier try has stored, so no new one is made.
func TestPrivacyInitLooksIntoTheStateDirectoryToo(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	other := t.TempDir()
	src := filesIn(other)
	env := map[string]string{envStateDir: dir, envCredentialFile: src.Path, envCredentialKey: src.IdentityPath}
	storeCredentials(t, dir, `["zz-marker"]`)
	if _, err := setUp(t, env, nil); !errors.Is(err, credential.ErrFileContent) || !strings.Contains(err.Error(), "does not hold a reference map") || !strings.Contains(causes(err), dir) {
		t.Errorf("%v", err)
	}
	if left := listing(t, other); left != "" || markIn(t, dir) != "" {
		t.Errorf("something was stored: %s", left)
	}
	storeCredentials(t, dir, `{"api_token":"x","#vault-names":"x"}`) // no key, and that is certain
	if _, err := setUp(t, env, nil); err != nil {
		t.Error(err)
	}
}

// TestARefusalMakesNoDirectory: the settings name a directory that is not there.
func TestARefusalMakesNoDirectory(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	above := t.TempDir()
	src := filesIn(filepath.Join(above, "none"))
	env := map[string]string{envStateDir: dir, envCredentialFile: src.Path, envCredentialKey: src.IdentityPath}
	key := privacy.NewKey()
	setMark(t, dir, key.ID())
	before := tree(t, dir)
	for want, given := range map[string]string{"its key is gone": "", "not the hostname key that this collector": privacy.NewKey().Text()} {
		var args []string
		if given != "" {
			args = []string{"--key-file", "-"}
		}
		if _, err := setUp(t, env, strings.NewReader(given), args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
		if left := listing(t, above); left != "" || tree(t, dir) != before {
			t.Errorf("%s: made %s", want, left)
		}
	}
	if _, err := setUp(t, env, strings.NewReader(key.Text()), "--key-file", "-"); err != nil || storedKey(t, filepath.Dir(src.Path)).ID() != key.ID() {
		t.Errorf("the right key: %v", err)
	}
}

// TestAKeyThatAPowerLossCanRemove: the key is in the file, but it is not known to
// be on the disk. The text says what that means until the command has worked.
func TestAKeyThatAPowerLossCanRemove(t *testing.T) {
	err := keyNotSetUp(fmt.Errorf("%w: /zz-marker", fsutil.ErrNotSynced))
	noSecret(t, "/zz-marker/state", "", err)
	for _, want := range []string{"the key is stored", "Do not start the service before this command has worked", "Run it again"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is missing: %v", want, err)
		}
	}
}

// TestPrivacyInitBesideRenewals: a service without the lock renews its
// certificate again and again while the command runs in another process. The mark
// and the last certificate are both there.
func TestPrivacyInitBesideRenewals(t *testing.T) {
	f := newEnrolledFixture(t, clock.System{}, 0)
	store, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	cmd, out := runElsewhere(t, f.dir, nil, "init")
	last := renewUntilEnded(t, f, store, cmd, out.String)
	if id := markIn(t, f.dir); id == "" || id != storedKey(t, f.dir).ID() {
		t.Errorf("mark %q", id)
	}
	if _, err := identity.Load(f.dir); err != nil || !strings.Contains(contentsOf(t, f.dir)["identity.pem"], last) {
		t.Errorf("the last certificate is not there: %v", err)
	}
}

// renew renews the certificate of store at the core and returns it.
func renew(t *testing.T, core *enroltest.Core, store *identity.Store) (chain string) {
	t.Helper()
	client, err := enrol.New(store.CoreURL(), &http.Client{Transport: store.Transport(core.Transport())}, "test")
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := identity.CSR(key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := client.Renew(context.Background(), csr)
	if err == nil {
		err = store.Replace(key, cred)
	}
	if err != nil {
		t.Fatal(err)
	}
	return cred.CertificateChain
}

// TestPrivacyInitWhenTheMarkCannotBeSet: the text says in which state the
// collector is and what to do.
func TestPrivacyInitWhenTheMarkCannotBeSet(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	lockelsewhere.Hold(t, dir, statedir.IdentityLock, statedir.Exclusive)
	out, err := setUp(t, map[string]string{envStateDir: dir}, nil)
	if !errors.Is(err, statedir.ErrLocked) || !strings.Contains(err.Error(), "the key is stored, but metadata-only mode is not set up") || !strings.Contains(err.Error(), "do not start the service before this command has worked") || !strings.Contains(err.Error(), "Run it again") || out != "" {
		t.Errorf("%v, output %q", err, out)
	}
}
