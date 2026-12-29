package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// setMark puts the mark of metadata-only mode with the key id at the end of
// identity.pem in dir, or takes it away with an empty id.
func setMark(t *testing.T, dir, id string) {
	t.Helper()
	p := filepath.Join(dir, "identity.pem")
	b, err := os.ReadFile(p) //nolint:gosec // a file of the test
	if err != nil {
		t.Fatal(err)
	}
	const name = "MEISCOPE METADATA-ONLY MODE"
	text, _, _ := strings.Cut(string(b), "-----BEGIN "+name)
	if id != "" {
		text += string(pem.EncodeToMemory(&pem.Block{Type: name, Bytes: fmt.Appendf(nil, `{"version":1,"key_id":%q,"since":"2026-12-27T08:00:00Z"}`, id)}))
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil { //nolint:gosec // a file of the test
		t.Fatal(err)
	}
}

// storeHostnameKey writes a credential file with text as the hostname key into
// dir, where the collector looks without settings.
func storeHostnameKey(t *testing.T, dir, text string) {
	t.Helper()
	storeCredentials(t, dir, fmt.Sprintf(`{"hostname_key":%q}`, text))
}

// storeCredentials writes a credential file with this JSON into dir.
func storeCredentials(t *testing.T, dir, content string) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var enc strings.Builder
	w, err := age.Encrypt(&enc, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Write([]byte(content))
	if err := errors.Join(err, w.Close(),
		os.WriteFile(filepath.Join(dir, credential.DefaultFile), []byte(enc.String()), 0o600),
		os.WriteFile(filepath.Join(dir, credential.DefaultKeyFile), []byte(id.String()+"\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// TestLoadPrivacy goes through both signs and the key. Host names are sent as
// they are only when there is no sign at all.
func TestLoadPrivacy(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	key, other := privacy.NewKey(), privacy.NewKey()
	const full, none = "full", ""
	hashed := "h1:" + key.ID()
	cred, credKey := filepath.Join(dir, credential.DefaultFile), filepath.Join(dir, credential.DefaultKeyFile)
	noKey := func() { _, _ = os.Remove(cred), os.Remove(credKey) }
	for name, c := range map[string]struct {
		mark, setting string
		prepare       func()
		epoch, err    string
	}{
		"no sign":                     {"", "", noKey, full, ""},
		"full":                        {"", "full", noKey, full, ""},
		"other credentials only":      {"", "", func() { storeHostnameKey(t, dir, "") }, full, ""},
		"key only":                    {"", "", nil, none, "begun and not finished"},
		"key only, full":              {"", "full", nil, none, "begun and not finished"},
		"key only, setting":           {"", "metadata_only", nil, none, "not set up for metadata-only mode"},
		"key only, damaged list":      {"", "", func() { storeCredentials(t, dir, `{"hostname_key":"x","#vault-names":"x"}`) }, none, "begun and not finished"},
		"a damaged list only":         {"", "", func() { storeCredentials(t, dir, `{"api_token":"x","#vault-names":"x"}`) }, full, ""},
		"nobody can tell":             {"", "", func() { _ = os.Remove(credKey) }, none, "nobody can tell"},
		"a key file only":             {"", "", func() { _ = os.Remove(cred) }, full, ""},
		"both":                        {key.ID(), "metadata_only", nil, hashed, ""},
		"both, with a space":          {key.ID(), " metadata_only ", nil, hashed, ""},
		"mark only":                   {key.ID(), "", nil, none, "MEISCOPE_PRIVACY_MODE=metadata_only is missing"},
		"mark and full":               {key.ID(), "full", nil, none, "MEISCOPE_PRIVACY_MODE=metadata_only is missing"},
		"setting only":                {"", "metadata_only", nil, none, "not set up for metadata-only mode"},
		"mistyped":                    {"", "metadata-only", nil, none, `is "metadata-only": it can be full or metadata_only`},
		"mistyped with mark":          {key.ID(), "Metadata_only", nil, none, "it can be full or metadata_only"},
		"another key":                 {other.ID(), "metadata_only", nil, none, "expected id " + other.ID() + ", found " + key.ID()},
		"damaged mark":                {"x", "metadata_only", nil, none, "damaged"},
		"damaged mark, no setting":    {"x", "", nil, none, "damaged"},
		"the credential file is gone": {key.ID(), "metadata_only", func() { _ = os.Remove(cred) }, none, "the credential file does not exist"},
		"its key is gone":             {key.ID(), "metadata_only", func() { _ = os.Remove(filepath.Join(dir, credential.DefaultKeyFile)) }, none, "credentials-key.txt: the key file of the credential file does not exist"},
		"both files are gone":         {key.ID(), "metadata_only", func() { _, _ = os.Remove(cred), os.Remove(filepath.Join(dir, credential.DefaultKeyFile)) }, none, "from your backup"},
		"no key in the file":          {key.ID(), "metadata_only", func() { storeHostnameKey(t, dir, "") }, none, "from your backup"},
		"a mistyped key":              {key.ID(), "metadata_only", func() { storeHostnameKey(t, dir, key.Text()+"x") }, none, "this is not a hostname key"},
		"a key anybody can guess":     {key.ID(), "metadata_only", func() { storeHostnameKey(t, dir, "mck1:"+strings.Repeat("a", 58)) }, none, "credential hostname_key"},
	} {
		setMark(t, dir, c.mark)
		storeHostnameKey(t, dir, key.Text())
		if c.prepare != nil {
			c.prepare()
		}
		before := listing(t, dir)
		getenv := envOf(map[string]string{envStateDir: dir, envPrivacyMode: c.setting})
		p, err := loadPrivacy(context.Background(), getenv, true)
		if p.Epoch() != c.epoch || (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %q, %v", name, p.Epoch(), err)
		}
		if err != nil && (p.Valid() || strings.Contains(err.Error(), "mck1:a") || strings.Contains(err.Error(), key.Text())) {
			t.Errorf("%s: a mode or a key beside an error: %v", name, err)
		}
		// While the mode is not offered the collector collects in one of the two.
		switch p, merr := modeToCollect(context.Background(), getenv, true); {
		case c.epoch == full:
			if merr != nil || p.Epoch() != full {
				t.Errorf("%s: %v", name, merr)
			}
		case merr == nil || p.Valid() || c.epoch == hashed && !errors.Is(merr, errModeNotOffered):
			t.Errorf("%s: something is collected: %v", name, merr)
		}
		metadataOnlyOffered = true
		if offered, oerr := modeToCollect(context.Background(), getenv, true); offered.Epoch() != c.epoch || (oerr == nil) != (c.err == "") {
			t.Errorf("%s, offered: %q, %v", name, offered.Epoch(), oerr)
		}
		metadataOnlyOffered = false
		if after := listing(t, dir); after != before {
			t.Errorf("%s: files were changed:\n%s\n%s", name, before, after)
		}
	}
	// Not enrolled: there is no mark to read, and the setting counts.
	for setting, ok := range map[string]bool{"": true, "metadata_only": false, "other": false} {
		p, err := loadPrivacy(context.Background(), envOf(map[string]string{envStateDir: t.TempDir(), envPrivacyMode: setting}), false)
		if p.Valid() != ok || (err == nil) != ok {
			t.Errorf("not enrolled, %q: %v", setting, err)
		}
	}
}

// listing is the names, sizes and times of the files in dir.
func listing(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		st, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %d %v\n", e.Name(), st.Size(), st.ModTime())
	}
	return b.String()
}

// TestCollectingCommandsStopInAnotherMode: with either sign, and with both, no
// command begins its work, and none keeps the lock.
func TestCollectingCommandsStopInAnotherMode(t *testing.T) {
	f := newEnrolledFixture(t, clock.System{}, 0)
	key := privacy.NewKey()
	for _, c := range []struct{ mark, setting, want string }{
		{key.ID(), "", "is missing"},
		{"", "metadata_only", "not set up"},
		{key.ID(), "metadata_only", "from your backup"}, // no credential file
		{"x", "", "damaged"},
	} {
		setMark(t, f.dir, c.mark)
		for name, cmd := range collectingWith(t, map[string]string{envStateDir: f.dir, envPrivacyMode: c.setting}, func() { t.Error("a command works") }) {
			if err := cmd(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s with %+v: %v", name, c, err)
			}
			if !lockelsewhere.Free(t, f.dir, statedir.PrivacyLock) {
				t.Errorf("%s left the lock behind", name)
			}
		}
	}
	if _, err := os.Lstat(filepath.Join(f.dir, credential.DefaultFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a credential file was made: %v", err)
	}
	setMark(t, f.dir, key.ID())
	storeHostnameKey(t, f.dir, key.Text())
	for name, cmd := range collectingWith(t, map[string]string{envStateDir: f.dir, envPrivacyMode: "metadata_only"}, func() { t.Error("a command works") }) {
		if err := cmd(context.Background()); !errors.Is(err, errModeNotOffered) {
			t.Errorf("%s in metadata-only mode: %v", name, err)
		}
	}
}

// TestRunOnAHostThatIsNotEnrolledInAnotherMode: the setting stops the probes of
// a scope file. Without one the service runs, so that enrol can follow.
func TestRunOnAHostThatIsNotEnrolledInAnotherMode(t *testing.T) {
	env := map[string]string{envStateDir: t.TempDir(), envPrivacyMode: "metadata_only"}
	_, stop := startRun(t, env)
	if err := stop(); err != nil {
		t.Error(err)
	}
	env[envScopeFile] = filepath.Join(t.TempDir(), "none.json")
	if err := runCmd(context.Background(), nil, io.Discard, io.Discard, envOf(env)); err == nil || !strings.Contains(err.Error(), "not set up for metadata-only mode") {
		t.Errorf("with a scope file: %v", err)
	}
}

// TestTheModeChangesWhileTheServiceWaits: a command changes the setup while the
// service waits for the lock. What the service read before does not count.
func TestTheModeChangesWhileTheServiceWaits(t *testing.T) {
	key := privacy.NewKey()
	for name, c := range map[string]struct {
		before, after string
		blocked       string
	}{
		"set":        {"", key.ID(), "privacy_mode"},
		"taken away": {key.ID(), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f, clk, rt, log := lockedRuntime(t)
			setMark(t, f.dir, c.before)
			release := lockelsewhere.Hold(t, f.dir, statedir.PrivacyLock, statedir.Exclusive)
			runUntilTheEnd(t, rt)
			waitSleepers(t, clk, 2) // the renewer and the wait for the lock
			setMark(t, f.dir, c.after)
			// A renewal in between must not bring the old setup back.
			clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
			waitSleepers(t, clk, 2)
			if f.core.Requests(enrol.CertificatePath) != 1 {
				t.Fatal("not renewed")
			}
			if _, marked, err := identity.ReadMark(f.dir); marked != (c.after != "") || err != nil {
				t.Errorf("the renewal changed the mark: %v, %v", marked, err)
			}
			release()
			clk.Advance(modeRetry)
			sleepers := 3 // the renewer, the scopes and CT
			if c.blocked != "" {
				sleepers = 2
			}
			waitSleepers(t, clk, sleepers)
			if st := rt.status(); st.Blocked != c.blocked || st.Scopes.Count != 1 || st.Certificate.State != "valid" {
				t.Errorf("status %+v", st)
			}
			if n := log.count(t, "ERROR", blockedByModeMessage); n != map[bool]int{true: 1}[c.blocked != ""] {
				t.Errorf("reported %d times", n)
			}
		})
	}
}

// TestTheServiceInAnotherMode: with a sign of metadata-only mode the service
// probes nothing, polls nothing and submits nothing. It renews its certificate
// and fetches scopes, so the core still hears from it.
func TestTheServiceInAnotherMode(t *testing.T) {
	key := privacy.NewKey()
	for name, prepare := range map[string]func(f *enrolledFixture){
		"no sign":      func(*enrolledFixture) {},
		"mark only":    func(f *enrolledFixture) { setMark(t, f.dir, key.ID()) },
		"key only":     func(f *enrolledFixture) { storeHostnameKey(t, f.dir, key.Text()) },
		"setting only": func(f *enrolledFixture) { f.env[envPrivacyMode] = "metadata_only" },
		"the credential file is lost": func(f *enrolledFixture) {
			f.env[envPrivacyMode] = "metadata_only"
			setMark(t, f.dir, key.ID())
			storeHostnameKey(t, f.dir, key.Text())
			if err := os.Remove(filepath.Join(f.dir, credential.DefaultFile)); err != nil {
				t.Fatal(err)
			}
		},
		"complete": func(f *enrolledFixture) {
			f.env[envPrivacyMode] = "metadata_only"
			setMark(t, f.dir, key.ID())
			storeHostnameKey(t, f.dir, key.Text())
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, clk, rt, _ := lockedRuntime(t)
			prepare(f)
			works := name == "no sign"
			runUntilTheEnd(t, rt)
			sleepers := map[bool]int{true: 3, false: 2}[works]
			waitSleepers(t, clk, sleepers)
			if signed, err := rt.sched.source(); err != nil || (len(signed) == 1) != works || len(rt.scopes.Signed()) != 1 {
				t.Errorf("%d scopes to probe, %v", len(signed), err)
			}
			if n := f.core.Requests(submit.OwnedDomainsPath); (n > 0) != works {
				t.Errorf("%d polls", n)
			}
			if n := f.core.Requests(submit.ScopesPath); n == 0 {
				t.Error("no scopes were fetched")
			}
			clk.Advance(rt.store.RenewAt().Sub(clk.Now()))
			waitSleepers(t, clk, sleepers)
			if f.core.Requests(enrol.CertificatePath) != 1 {
				t.Error("not renewed")
			}
			if n := f.core.Requests(submit.ObservationsPath); !works && n != 0 {
				t.Errorf("%d submissions", n)
			}
			if st := rt.status(); (st.Blocked == "") != works || !works && st.Blocked != blockedByMode {
				t.Errorf("blocked %q", st.Blocked)
			}
			if _, err := os.Lstat(filepath.Join(f.dir, credential.DefaultFile)); name == "the credential file is lost" && !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a credential file was made: %v", err)
			}
		})
	}
}

// TestKeyPlaceThatIsNotThereIsNoKey: when the settings name a credential file
// that is missing, or a directory, the key check says what is wrong, never
// with the path.
func TestKeyPlaceThatIsNotThereIsNoKey(t *testing.T) {
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	other := t.TempDir()
	src := filesIn(other)
	setMark(t, dir, privacy.NewKey().ID())
	env := map[string]string{
		envStateDir: dir, envPrivacyMode: modeMetadataOnly,
		envCredentialFile: src.Path, envCredentialKey: src.IdentityPath,
	}
	get := func() error {
		_, err := loadPrivacy(context.Background(), envOf(env), true)
		return err
	}
	const (
		noKey   = "this collector is set up for metadata-only mode, but its key (credential hostname_key) cannot be read: credential not found. Put the credential file and its key file back from your backup"
		refused = "this collector is set up for metadata-only mode, but its key (credential hostname_key) cannot be read: not a regular file, or its owner or rights. Put the credential file and its key file back from your backup"
	)
	storeCredentials(t, other, `{"api_token":"one"}`) // there, but without a key
	if err := get(); err == nil || !strings.Contains(err.Error(), noKey) {
		t.Fatalf("no key in the file: %v", err)
	}
	for name, c := range map[string]struct {
		spoil func()
		want  string
	}{
		"missing file": {func() { _ = os.RemoveAll(src.Path) }, noKey},
		"a directory": {
			func() {
				_ = os.RemoveAll(src.Path)
				_ = os.MkdirAll(filepath.Join(src.Path, "zz"), 0o700)
			},
			refused,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_ = os.RemoveAll(src.Path)
			storeCredentials(t, other, `{"api_token":"one"}`)
			c.spoil()
			err := get()
			if err == nil || strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want text without a path", err)
			}
		})
	}
}

// TestKeyPlaceThatIsNotThereIsNoKeyUnreadable: a named credential file that is
// refused for its owner or rights says so, without the path. It is skipped
// where the file cannot be made unreadable for the user running the test.
func TestKeyPlaceThatIsNotThereIsNoKeyUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("cannot make a file unreadable for this user")
	}
	offerMode(t)
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	other := t.TempDir()
	src := filesIn(other)
	setMark(t, dir, privacy.NewKey().ID())
	env := map[string]string{
		envStateDir: dir, envPrivacyMode: modeMetadataOnly,
		envCredentialFile: src.Path, envCredentialKey: src.IdentityPath,
	}
	get := func() error {
		_, err := loadPrivacy(context.Background(), envOf(env), true)
		return err
	}
	storeCredentials(t, other, `{"api_token":"one"}`)
	if err := os.Chmod(src.Path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(src.Path, 0o600) })
	want := "this collector is set up for metadata-only mode, but its key (credential hostname_key) cannot be read: not a regular file, or its owner or rights. Put the credential file and its key file back from your backup"
	if err := get(); err == nil || strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want refused text without a path", err)
	}
}
