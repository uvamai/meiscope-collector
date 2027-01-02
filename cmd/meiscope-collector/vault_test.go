package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/vault"
)

const testSetup = `{"version":1,"hashicorp":{"address":"https://vault.example.com:8200","role_id":"role-1"},
 "credentials":{"api_token":{"mount":"secret","kv":2,"path":"meiscope/api","field":"token"},
                "certspotter_api_key":{"mount":"secret","kv":2,"path":"meiscope/ct","field":"key","for":"ct"}}}`

// mapReader is a vault that holds these values and refuses everything else.
type mapReader map[string]string

func (m mapReader) Read(_ context.Context, name string, _ vault.Entry) (credential.Secret, error) {
	if v, ok := m[name]; ok {
		return credential.NewSecret(v), nil
	}
	return credential.Secret{}, errors.New("refused")
}

var fullVault = mapReader{"api_token": "new-value", "certspotter_api_key": "k"}

// vaultHost is a host with a credential file and a setup to install.
type vaultHost struct {
	t                *testing.T
	getenv           func(string) string
	file             credential.FileSource
	setup, installed string
}

// newVaultHost makes a host whose program has the reader r; nil is the
// program as it is.
func newVaultHost(t *testing.T, r vault.Reader) *vaultHost {
	t.Helper()
	dir := t.TempDir()
	h := &vaultHost{
		t: t, getenv: credEnv(dir), setup: filepath.Join(dir, "my-vault.json"),
		installed: filepath.Join(dir, "state", vault.FileName),
	}
	if r != nil {
		old := newVaultReader
		newVaultReader = func(*vault.Config, func(string) string, vault.OwnFunc, credential.Source) (vault.Reader, error) {
			return r, nil
		}
		t.Cleanup(func() { newVaultReader = old })
	}
	var err error
	if h.file, _, err = fileSource(h.getenv); err != nil {
		t.Fatal(err)
	}
	h.write(testSetup)
	if err := errors.Join(credential.InitIdentity(h.file.IdentityPath),
		h.file.Set("api_token", "old-value"), h.file.Set("local_token", "local")); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *vaultHost) write(setup string) {
	h.t.Helper()
	if err := os.WriteFile(h.setup, []byte(setup), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *vaultHost) run(args ...string) (string, error) {
	var out bytes.Buffer
	err := credentialCmd(context.Background(), args, strings.NewReader("typed\n"), &out, &out, h.getenv)
	for _, v := range []string{"old-value", "new-value", "typed"} {
		if strings.Contains(out.String(), v) || err != nil && strings.Contains(err.Error(), v) {
			h.t.Errorf("%v shows a value", args)
		}
	}
	return out.String(), err
}

func (h *vaultHost) wantErr(want string, args ...string) {
	h.t.Helper()
	if out, err := h.run(args...); err == nil || !strings.Contains(err.Error(), want) {
		h.t.Errorf("%v: %v (%s), want %q", args, err, out, want)
	}
}

func (h *vaultHost) ok(args ...string) string {
	h.t.Helper()
	out, err := h.run(args...)
	if err != nil {
		h.t.Fatalf("%v: %v (%s)", args, err, out)
	}
	return out
}

func (h *vaultHost) get(ref string) error {
	h.t.Helper()
	src, err := defaultCredentialSource(h.getenv)
	if err != nil {
		h.t.Fatal(err)
	}
	_, err = src.Get(context.Background(), ref)
	return err
}

func (h *vaultHost) state() (mark string, installed bool) {
	h.t.Helper()
	c, err := h.file.Contents()
	if err != nil {
		h.t.Fatal(err)
	}
	_, err = os.Stat(h.installed)
	return strings.Join(c.VaultNames, " "), err == nil
}

// unchanged checks that a refused command left everything as it was.
func (h *vaultHost) unchanged() {
	h.t.Helper()
	if mark, installed := h.state(); mark != "" || installed {
		h.t.Errorf("mark %q, installed %v", mark, installed)
	}
	if v, err := h.file.Get(context.Background(), "api_token"); err != nil || v.Reveal() != "old-value" {
		h.t.Errorf("the value in the file is lost: %v", err)
	}
}

// TestSetupWithoutSignInSecretChangesNothing: an Azure Key Vault setup with a
// client secret, and a HashiCorp setup, whose sign-in secret is not in the
// credential file, fail before anything is sent, and change nothing.
func TestSetupWithoutSignInSecretChangesNothing(t *testing.T) {
	h := newVaultHost(t, nil)
	h.write(`{"version":1,"azure":{"vault":"kv-meiscope","auth":"client_secret","tenant_id":"example.com","client_id":"0f8fad5b-d9cb-469f-a165-70867728950e"},"credentials":{"api_token":{"secret":"api-token"}}}`)
	out, err := h.run("vault", "use", h.setup, "--remove-file-values")
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(out, "the sign-in secret vault_client_secret cannot be read") {
		t.Errorf("azure: %v: %s", err, out)
	}
	h.unchanged()
	h.write(testSetup)
	out, err = h.run("vault", "use", h.setup, "--remove-file-values")
	if err == nil || !strings.Contains(err.Error(), "nothing was changed") || !strings.Contains(out, "the sign-in secret vault_secret_id cannot be read") {
		t.Errorf("%v: %s", err, out)
	}
	h.unchanged()
}

func TestVaultUseChangesNothingBeforeEveryReadWorks(t *testing.T) {
	for name, r := range map[string]mapReader{
		"refused": {"api_token": "new-value"},
		"empty":   {"api_token": "new-value", "certspotter_api_key": ""},
	} {
		h := newVaultHost(t, r)
		out, err := h.run("vault", "use", h.setup, "--remove-file-values")
		if err == nil || !strings.Contains(err.Error(), "1 of 2") ||
			!strings.Contains(out, "certspotter_api_key: FAILED") || !strings.Contains(out, "api_token: works") {
			t.Errorf("%s: %v: %s", name, err, out)
		}
		h.unchanged()
	}
	h := newVaultHost(t, fullVault)
	h.wantErr("value for api_token; nothing was changed. Run the command again with --remove-file-values", "vault", "use", h.setup)
	_, missing := os.Stat(h.setup + "x")
	h.wantErr(errors.Unwrap(missing).Error(), "vault", "use", h.setup+"x", "--remove-file-values")
	h.write(strings.Replace(testSetup, "https:", "http:", 1))
	h.wantErr("address", "vault", "use", h.setup, "--remove-file-values")
	h.unchanged()
}

// TestVaultOffWithNothingMakesNothing: on a host without a vault and without
// a credential file, "vault off" says so and makes no directory or lock.
func TestVaultOffWithNothingMakesNothing(t *testing.T) {
	dir := t.TempDir()
	getenv := envOf(map[string]string{
		"MEISCOPE_CREDENTIAL_FILE":     filepath.Join(dir, "creds", "c.age"),
		"MEISCOPE_CREDENTIAL_KEY_FILE": filepath.Join(dir, "creds", "id.txt"),
		envStateDir:                    filepath.Join(dir, "state"),
	})
	var out bytes.Buffer
	err := credentialCmd(context.Background(), []string{"vault", "off", "--yes"}, strings.NewReader(""), &out, &out, getenv)
	if err == nil || !strings.Contains(err.Error(), "no vault is set up") {
		t.Fatalf("%v (%s)", err, out.String())
	}
	if made, err := os.ReadDir(dir); err != nil || len(made) != 0 {
		t.Fatalf("made %v (%v)", made, err)
	}
}

func TestVaultUseAndOff(t *testing.T) {
	h := newVaultHost(t, fullVault)
	h.wantErr("no vault is set up", "vault", "off", "--yes")
	if out := h.ok("vault", "use", "--remove-file-values", h.setup); !strings.Contains(out, "old backups") {
		t.Errorf("use: %s", out)
	}
	if mark, installed := h.state(); mark != "api_token certspotter_api_key" || !installed {
		t.Fatalf("mark %q, installed %v", mark, installed)
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{h.installed: 0o600, filepath.Dir(h.installed): 0o700} {
			if st, err := os.Stat(p); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v, want mode %o", p, err, want)
			}
		}
	}
	if _, err := h.file.Get(context.Background(), "api_token"); !errors.Is(err, credential.ErrNotFound) {
		t.Errorf("the old value is still in the file: %v", err)
	}
	if err := h.get("api_token"); err != nil {
		t.Errorf("from the vault: %v", err)
	}
	if err := h.get("local_token"); err != nil {
		t.Errorf("a name of the file: %v", err)
	}
	h.wantErr("comes from the vault", "set", "api_token")
	if out := h.ok("list"); out != "vault  api_token\nvault  certspotter_api_key\nfile   local_token\n" {
		t.Errorf("list: %q", out)
	}
	// A setup with fewer names: the one that was dropped is named.
	h.write(strings.Replace(testSetup, "api_token", "second_token", 1))
	fullVault["second_token"] = "v"
	defer delete(fullVault, "second_token")
	if out := h.ok("vault", "use", h.setup); !strings.Contains(out, "have no value now: api_token\n") {
		t.Errorf("another setup: %s", out)
	}

	h.wantErr("--yes", "vault", "off")
	if _, installed := h.state(); !installed {
		t.Error("removed without --yes")
	}
	if out := h.ok("vault", "off", "--yes"); !strings.Contains(out, "no value: certspotter_api_key, second_token") {
		t.Errorf("off: %s", out)
	}
	if mark, installed := h.state(); mark != "" || installed {
		t.Errorf("after off: mark %q, installed %v", mark, installed)
	}
	h.ok("set", "api_token")
}

// TestVaultUseInterrupted: the setup is written and the credential file is
// not. The old value is not used, and the same command finishes the work.
func TestVaultUseInterrupted(t *testing.T) {
	h := newVaultHost(t, fullVault)
	conf, err := vault.ReadFile(h.setup, vaultEnv(h.getenv))
	if err != nil {
		t.Fatal(err)
	}
	b, err := conf.Install(filepath.Dir(h.setup), vaultEnv(h.getenv))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Mkdir(filepath.Dir(h.installed), 0o700), os.WriteFile(h.installed, b, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := h.get("api_token"); !errors.Is(err, vault.ErrBoth) {
		t.Errorf("name in both places: %v", err)
	}
	if out, err := h.run("vault", "off"); err == nil || !strings.Contains(out, "is used again, which may be an old one, for: api_token\n") ||
		!strings.Contains(out, "have no value: certspotter_api_key\n") {
		t.Errorf("off does not say what comes back: %v (%s)", err, out)
	}
	h.wantErr("comes from the vault", "set", "certspotter_api_key")
	h.ok("vault", "use", h.setup, "--remove-file-values")
	if mark, _ := h.state(); mark != "api_token certspotter_api_key" {
		t.Errorf("mark %q", mark)
	}
}

// TestVaultOffWithoutAUsableSetup: a lost or damaged setup can be cleared.
func TestVaultOffWithoutAUsableSetup(t *testing.T) {
	for name, spoil := range map[string]func(string) error{
		"lost":    os.Remove,
		"damaged": func(p string) error { return os.WriteFile(p, []byte("{"), 0o600) },
	} {
		h := newVaultHost(t, fullVault)
		h.ok("vault", "use", h.setup, "--remove-file-values")
		if err := spoil(h.installed); err != nil {
			t.Fatal(err)
		}
		if err := h.get("api_token"); !errors.Is(err, vault.ErrSetup) {
			t.Errorf("%s: %v", name, err)
		}
		if out := h.ok("vault", "off", "--yes"); !strings.Contains(out, "api_token") {
			t.Errorf("%s: %s", name, out)
		}
		if mark, installed := h.state(); mark != "" || installed {
			t.Errorf("%s: mark %q, installed %v", name, mark, installed)
		}
	}
}

// TestVaultOffNamesEveryValueThatCountsAgain: with a damaged setup and no mark
// no value of the file is used, and after "off" every one is.
func TestVaultOffNamesEveryValueThatCountsAgain(t *testing.T) {
	h := newVaultHost(t, fullVault)
	if err := errors.Join(h.file.Set("buffer_key", "v"), os.Mkdir(filepath.Dir(h.installed), 0o700), os.WriteFile(h.installed, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := h.get("local_token"); !errors.Is(err, vault.ErrSetup) {
		t.Errorf("before: %v", err)
	}
	out, err := h.run("vault", "off")
	if err == nil || !strings.Contains(out, "for: api_token, local_token\n") {
		t.Errorf("%v (%s)", err, out)
	}
	h.ok("vault", "off", "--yes")
	if err := h.get("local_token"); err != nil {
		t.Errorf("after: %v", err)
	}
}

// TestTheBufferKeyIsNotRemovedByMistake: a command under sudo does not see the
// service's setting that gives the key another name.
func TestTheBufferKeyIsNotRemovedByMistake(t *testing.T) {
	h := newVaultHost(t, fullVault)
	key := base64.StdEncoding.EncodeToString(make([]byte, buffer.KeySize))
	if err := h.file.Set("api_token", key); err != nil {
		t.Fatal(err)
	}
	stays := func() {
		t.Helper()
		if v, err := h.file.Get(context.Background(), "api_token"); err != nil || v.Reveal() != key {
			t.Errorf("the key is lost: %v", err)
		}
	}
	h.wantErr("form of the key for the local buffer", "delete", "api_token")
	h.wantErr("form of the key for the local buffer", "vault", "use", h.setup, "--remove-file-values")
	if _, installed := h.state(); installed {
		t.Error("the setup was installed")
	}
	stays()
	getenv := h.getenv
	named := ""
	h.getenv = func(k string) string {
		if k == envBufferKeyRef {
			return named
		}
		return getenv(k)
	}
	named = "api_token"
	h.wantErr("reserved", "delete", "api_token")
	h.wantErr("reserved", "vault", "use", h.setup, "--remove-file-values")
	stays()
	named = DefaultBufferKeyRef // the admin says that the service uses this one
	h.ok("delete", "api_token")
}

// lateSetup is a terminal at which the value is typed after somebody else has
// put a setup in place.
type lateSetup struct {
	install func() error
	r       io.Reader
}

func (l *lateSetup) Read(p []byte) (int, error) {
	if l.install != nil {
		if err := l.install(); err != nil {
			return 0, err
		}
		l.install = nil
	}
	return l.r.Read(p)
}

// TestSetLooksAgainAfterTheValueIsTyped: typing can take minutes, and the lock
// is not held for so long.
func TestSetLooksAgainAfterTheValueIsTyped(t *testing.T) {
	h := newVaultHost(t, fullVault)
	in := &lateSetup{func() error {
		return errors.Join(os.Mkdir(filepath.Dir(h.installed), 0o700), os.WriteFile(h.installed, []byte(testSetup), 0o600))
	}, strings.NewReader("typed\n")}
	err := credentialCmd(context.Background(), []string{"set", "certspotter_api_key"}, in, io.Discard, io.Discard, h.getenv)
	if err == nil || !strings.Contains(err.Error(), "comes from the vault") {
		t.Errorf("%v", err)
	}
	if _, err := h.file.Get(context.Background(), "certspotter_api_key"); !errors.Is(err, credential.ErrNotFound) {
		t.Errorf("the value was stored: %v", err)
	}
}

// slowRunnerLockWait raises the credential-file lock wait for the duration of
// the test: on a slow runner two commands that contend for the lock must not
// be refused only because the runner starved one of them. The product default
// is left as it is; MEISCOPE_TEST_LOCK_WAIT overrides the test's wait.
func slowRunnerLockWait(t *testing.T) {
	t.Helper()
	d := 2 * time.Minute
	if v := os.Getenv("MEISCOPE_TEST_LOCK_WAIT"); v != "" {
		var err error
		if d, err = time.ParseDuration(v); err != nil {
			t.Fatalf("MEISCOPE_TEST_LOCK_WAIT: %v", err)
		}
	}
	old := statedir.LockWait
	statedir.LockWait = d
	t.Cleanup(func() { statedir.LockWait = old })
}

// TestCommandsAtTheSameTime: each reads, changes and writes; without a lock
// over all of it a deleted value returns or a new one is lost.
func TestCommandsAtTheSameTime(t *testing.T) {
	const rounds = 200
	slowRunnerLockWait(t)
	h := newVaultHost(t, fullVault)
	both := func(a, b []string) (errA, errB error) {
		var wg sync.WaitGroup
		wg.Go(func() { _, errA = h.run(a...) })
		wg.Go(func() { _, errB = h.run(b...) })
		wg.Wait()
		return errA, errB
	}
	has := func(ref string) bool {
		t.Helper()
		c, err := h.file.Contents()
		if err != nil {
			t.Fatal(err)
		}
		_, ok := c.Get(ref)
		return ok
	}
	for i := range rounds {
		h.ok("set", "api_token")
		if err := errors.Join(both([]string{"delete", "api_token"}, []string{"set", "new_token"})); err != nil {
			t.Fatal(err)
		}
		if has("api_token") || !has("new_token") {
			t.Fatalf("round %d: deleted value there %v, new value there %v", i, has("api_token"), has("new_token"))
		}
		h.ok("delete", "new_token")
	}
	for i := range rounds {
		useErr, _ := both([]string{"vault", "use", h.setup, "--remove-file-values"}, []string{"set", "api_token"})
		if mark, installed := h.state(); useErr != nil || !installed || mark == "" || has("api_token") {
			t.Fatalf("round %d, use: %v, installed %v, mark %q, value in the file %v", i, useErr, installed, mark, has("api_token"))
		}
		offErr, setErr := both([]string{"vault", "off", "--yes"}, []string{"set", "api_token"})
		if mark, installed := h.state(); offErr != nil || installed || mark != "" || has("api_token") != (setErr == nil) {
			t.Fatalf("round %d, off: %v, installed %v, mark %q; set: %v, value in the file %v", i, offErr, installed, mark, setErr, has("api_token"))
		}
	}
}

func TestCredentialDelete(t *testing.T) {
	h := newVaultHost(t, nil)
	h.ok("delete", "local_token")
	h.wantErr("not found", "delete", "local_token")
	h.wantErr("reserved", "delete", "buffer_key")
	h.wantErr("usage", "delete")
	for _, args := range [][]string{{"vault"}, {"vault", "on"}, {"vault", "use"}, {"vault", "use", "a", "b"}, {"vault", "off", "x"}} {
		h.wantErr("usage", args...)
	}
	getenv := h.getenv
	h.getenv = func(k string) string {
		if k == envBufferKeyRef {
			return "api_token"
		}
		return getenv(k)
	}
	h.wantErr("reserved", "delete", "api_token")
}

// TestVaultEnv: the rules on proxies need the one the collector uses.
func TestVaultEnv(t *testing.T) {
	for want, env := range map[string]map[string]string{
		"http://a:1": {"MEISCOPE_PROXY_URL": "http://a:1", "HTTPS_PROXY": "http://b:1"},
		"http://b:1": {"HTTPS_PROXY": "http://b:1"},
		"http://c:1": {"https_proxy": "http://c:1"},
	} {
		if got := vaultEnv(envOf(env)).ProxyURL; got != want {
			t.Errorf("%v: %q", env, got)
		}
	}
	e := vaultEnv(envOf(map[string]string{"MEISCOPE_PROXY_CREDENTIAL": "login", envBufferKeyRef: "spool"}))
	if e.ProxyRef != "login" || len(e.OwnRefs) != 1 || e.OwnRefs[0] != "spool" {
		t.Errorf("%+v", e)
	}
}

// TestVaultCommandsRepairADamagedMark: the message about it sends the admin to
// "vault use", so that has to work.
func TestVaultCommandsRepairADamagedMark(t *testing.T) {
	for _, args := range [][]string{{"use", "--remove-file-values"}, {"off", "--yes"}} {
		h := newVaultHost(t, fullVault)
		if args[0] == "use" {
			args = append(args, h.setup)
		}
		key, err := os.ReadFile(h.file.IdentityPath)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := age.ParseIdentities(bytes.NewReader(key))
		if err != nil {
			t.Fatal(err)
		}
		var enc bytes.Buffer
		w, err := age.Encrypt(&enc, ids[0].(*age.X25519Identity).Recipient())
		if err != nil {
			t.Fatal(err)
		}
		_, err = w.Write([]byte(`{"#vault-names":"x","local_token":"local"}`))
		if err := errors.Join(err, w.Close(), os.WriteFile(h.file.Path, enc.Bytes(), 0o600)); err != nil {
			t.Fatal(err)
		}
		if err := h.get("local_token"); !errors.Is(err, credential.ErrVaultNames) {
			t.Errorf("before: %v", err)
		}
		h.ok(append([]string{"vault"}, args...)...)
		if err := h.get("local_token"); err != nil {
			t.Errorf("after %s: %v", args[0], err)
		}
	}
}

// TestVaultCommandsControlNoTerminal: the service's user can write the
// credential file, the mark for the vault included, and root reads what "use"
// and "off" say about its names at a terminal.
func TestVaultCommandsControlNoTerminal(t *testing.T) {
	// esc has a value in the file, bare has none: "off" names them in two lists.
	const esc, shown = "\x1b]0;title\x07", `"\x1b]0;title\a" (not a credential name)`
	const shownBare = `"\x1b[2J" (not a credential name)`
	clean := func(out string) {
		t.Helper()
		if strings.ContainsFunc(out, func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') }) {
			t.Errorf("%q", out)
		}
	}
	plant := func(h *vaultHost) {
		t.Helper()
		plantCredentialFile(t, h.file, map[string]string{
			"local_token": "local", esc: "v", "#vault-names": `["api_token","certspotter_api_key","` + `\u001b]0;title\u0007` + `","` + `\u001b[2J` + `"]`,
		})
	}
	// use: a marked name that the setup no longer lists is named.
	h := newVaultHost(t, fullVault)
	h.ok("vault", "use", h.setup, "--remove-file-values")
	plant(h)
	out := h.ok("vault", "use", h.setup)
	if !strings.Contains(out, "have no value now: "+shown+", "+shownBare+"\n") {
		t.Errorf("use: %q", out)
	}
	clean(out)
	// off: marked names without a value, and with a value that counts again.
	plant(h)
	out, err := h.run("vault", "off")
	if err == nil || !strings.Contains(out, "have no value: "+shownBare+", api_token, certspotter_api_key\n") || !strings.Contains(out, "for: "+shown+"\n") {
		t.Errorf("off: %v, %q", err, out)
	}
	clean(out)
	// list: the mark itself is not a name.
	if out := h.ok("list"); out != "file   "+shown+"\nvault  api_token\nvault  certspotter_api_key\nfile   local_token\n" {
		t.Errorf("list: %q", out)
	}
}
