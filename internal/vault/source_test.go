package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/credential"
)

type fakeReader struct {
	values map[string]string
	err    error
	reads  []string
}

func (f *fakeReader) Read(_ context.Context, name string, _ Entry) (credential.Secret, error) {
	f.reads = append(f.reads, name)
	return credential.NewSecret(f.values[name]), f.err
}

type fakeSource struct{}

func (fakeSource) Get(_ context.Context, ref string) (credential.Secret, error) {
	return credential.NewSecret("other:" + ref), nil
}

// host is a state directory with a credential file in it.
type host struct {
	t    *testing.T
	dir  string
	file credential.FileSource
}

func newHost(t *testing.T) host {
	t.Helper()
	dir := t.TempDir()
	h := host{t, dir, credential.FileSource{Path: filepath.Join(dir, "c.age"), IdentityPath: filepath.Join(dir, "id.txt")}}
	h.must(credential.InitIdentity(h.file.IdentityPath))
	h.set("local_token", "local")
	h.set("buffer_key", "own")
	h.set("vault_secret_id", "sign-in")
	return h
}

func (h host) must(err error) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h host) set(ref, v string) { h.t.Helper(); h.must(h.file.Set(ref, v)) }

func (h host) setup(s string) {
	h.t.Helper()
	h.must(os.WriteFile(filepath.Join(h.dir, FileName), []byte(s), 0o600))
}

func (h host) mark() {
	h.t.Helper()
	h.must(h.file.WithLock(context.Background(), true, func(l *credential.Locked) error {
		return l.SetVaultNames([]string{"api_token"})
	}))
}

func (h host) open(r Reader) *Source {
	return Open(h.dir, Env{OwnRefs: []string{"spool_key"}}, &h.file, nil, r)
}

// get returns the value, or a word for the error.
func get(s credential.Source, ref string) string {
	v, err := s.Get(context.Background(), ref)
	if err == nil {
		return v.Reveal()
	}
	if !v.Empty() {
		return "a value together with an error"
	}
	for word, e := range map[string]error{
		"none": credential.ErrNotFound, "no access": ErrNoAccess, "both": ErrBoth, "setup": ErrSetup, "no reader": ErrNoReader,
		"reserved": credential.ErrReserved, "other use": ErrOtherUse, "no file": credential.ErrNoFile,
	} {
		if errors.Is(err, e) {
			return word
		}
	}
	return err.Error()
}

// TestANameHasOnePlace goes through every way in which a value that was moved
// to the vault could come from the file again.
func TestANameHasOnePlace(t *testing.T) {
	works := &fakeReader{values: map[string]string{"api_token": "vault"}}
	for name, c := range map[string]struct {
		prepare func(h host)
		reader  Reader
		api     string // what api_token gives
		local   string // what local_token gives
		other   string // what a name nobody set up gives
	}{
		"no vault":                    {func(host) {}, works, "none", "local", "none"},
		"no vault, value in the file": {func(h host) { h.set("api_token", "old") }, works, "old", "local", "none"},
		"in use":                      {func(h host) { h.setup(hashi); h.mark() }, works, "vault", "local", "none"},
		"in use, mark lost":           {func(h host) { h.setup(hashi) }, works, "vault", "local", "none"},
		"value also in the file":      {func(h host) { h.set("api_token", "old"); h.setup(hashi) }, works, "both", "local", "none"},
		"setup lost":                  {host.mark, works, "setup", "local", "none"},
		"setup damaged":               {func(h host) { h.mark(); h.setup(hashi[:40]) }, works, "setup", "local", "setup"},
		"setup damaged, mark lost":    {func(h host) { h.setup("") }, works, "setup", "setup", "setup"},
		"setup is a directory": {func(h host) {
			h.mark()
			h.must(os.Mkdir(filepath.Join(h.dir, FileName), 0o700))
		}, works, "setup", "local", "setup"},
		"setup without the marked name": {func(h host) {
			h.mark()
			h.setup(strings.Replace(hashi, "api_token", "other_token", 1))
		}, works, "setup", "local", "none"},
		"version without a reader": {func(h host) { h.setup(hashi); h.mark() }, nil, "no reader", "local", "none"},
		"vault refuses":            {func(h host) { h.setup(hashi); h.mark() }, &fakeReader{err: errors.New("refused")}, "vault: refused", "local", "none"},
		"empty value":              {func(h host) { h.setup(hashi); h.mark() }, &fakeReader{}, "vault: the value is empty", "local", "none"},
		"credential file lost":     {func(h host) { h.setup(hashi); h.must(os.Remove(h.file.Path)) }, works, "no file", "no file", "no file"},
		"credential file lost, managed identity": {func(h host) {
			h.setup(azureMI)
			h.must(os.Remove(h.file.Path))
		}, works, "vault", "no file", "no file"},
		"credential file lost, client secret": {func(h host) {
			h.setup(azureApp)
			h.must(os.Remove(h.file.Path))
		}, works, "no file", "no file", "no file"},
		"managed identity, value in both": {func(h host) { h.setup(azureMI); h.set("api_token", "old") }, works, "both", "local", "none"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			c.prepare(h)
			s := h.open(c.reader)
			for ref, want := range map[string]string{"api_token": c.api, "local_token": c.local, "no_token": c.other} {
				if got := get(s, ref); got != want {
					t.Errorf("%s: %q, want %q", ref, got, want)
				}
			}
		})
	}
}

// TestAnUnusableSetupWithoutAMark: a finished installation leaves a mark. A
// setup without one was interrupted, or an older credential file was put
// back, so the values in the file may be old ones and are not used.
func TestAnUnusableSetupWithoutAMark(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(h host)
		env     Env
	}{
		"empty":                     {prepare: func(h host) { h.setup("") }},
		"cut":                       {prepare: func(h host) { h.setup(hashi[:40]) }},
		"newer":                     {prepare: func(h host) { h.setup(strings.Replace(hashi, `"version":1`, `"version":2`, 1)) }},
		"no file":                   {prepare: func(h host) { h.must(os.Mkdir(filepath.Join(h.dir, FileName), 0o700)) }},
		"does not fit the settings": {func(h host) { h.setup(hashi) }, Env{ProxyRef: "api_token"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.set("api_token", "old")
			c.prepare(h)
			s := Open(h.dir, c.env, &h.file, nil, &fakeReader{})
			for _, ref := range []string{"api_token", "local_token", "no_token"} {
				if got := get(s, ref); got != "setup" {
					t.Errorf("%s: %q", ref, got)
				}
			}
			if v, err := s.Own(context.Background(), "buffer_key"); err != nil || v.Reveal() != "own" {
				t.Errorf("an own secret: %v", err)
			}
		})
	}
}

// TestMessagesNameTheCredential: the advice in them needs the name. Right
// after a change the running service still has the old setup, so the first
// advice is the restart, not to delete what may be the new value.
func TestMessagesNameTheCredential(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(h host)
		want    []string
	}{
		"both":      {func(h host) { h.set("api_token", "new"); h.setup(hashi) }, []string{"restart the collector", "credential delete api_token"}},
		"setup":     {host.mark, []string{"for api_token", "credential vault use", "credential vault off"}},
		"damaged":   {func(h host) { h.setup("") }, []string{"api_token is not used", "credential vault use", "credential vault off"}},
		"other use": {func(h host) { h.setup(strings.Replace(hashi, `"token"}`, `"token","for":"ct"}`, 1)) }, []string{"api_token is for ct only"}},
	} {
		h := newHost(t)
		c.prepare(h)
		_, err := h.open(&fakeReader{}).Get(context.Background(), "api_token")
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		at := 0
		for _, w := range c.want {
			i := strings.Index(err.Error()[at:], w)
			if i < 0 {
				t.Errorf("%s: %q is not in its place: %v", name, w, err)
				break
			}
			at += i
		}
	}
}

// TestAFailedReadIsNeverNotConfigured: some callers go on without a
// credential that is not configured.
func TestAFailedReadIsNeverNotConfigured(t *testing.T) {
	h := newHost(t)
	h.setup(hashi)
	_, err := h.open(&fakeReader{err: fmt.Errorf("404: %w", credential.ErrNotFound)}).Get(context.Background(), "api_token")
	if err == nil || errors.Is(err, credential.ErrNotFound) {
		t.Errorf("%v", err)
	}
}

// TestAnUnlistedNameAsksNobody: only listed names lead to a request.
func TestAnUnlistedNameAsksNobody(t *testing.T) {
	h := newHost(t)
	h.setup(hashi)
	r := &fakeReader{values: map[string]string{"api_token": "vault"}}
	s := h.open(r)
	for _, ref := range []string{
		"local_token", "no_token", "../api_token", "secret/data/meiscope/api", "API_TOKEN",
		"#vault-names", "", "vault_secret_id", "buffer_key",
	} {
		_ = get(s, ref)
	}
	if len(r.reads) != 0 {
		t.Errorf("reads: %v", r.reads)
	}
}

// TestReservedNames: the collector's own secrets are no credentials, whoever
// asks, and only they can be read as its own.
func TestReservedNames(t *testing.T) {
	h := newHost(t)
	h.set("spool_key", "spool")
	noFile := Open(t.TempDir(), Env{OwnRefs: []string{"spool_key"}}, nil, fakeSource{}, nil)
	for _, s := range []*Source{h.open(nil), noFile} {
		for _, ref := range []string{
			"hostname_key", "hostname_key_previous", "buffer_key", "spool_key",
			"vault_secret_id", "vault_client_secret", "signin_mark_key",
		} {
			for _, user := range []string{"", credential.UserProxy, credential.UserCT, credential.UserADCS, credential.UserReceiver, credential.UserAdapter("x")} {
				if got := get(credential.For(s, user), ref); got != "reserved" {
					t.Errorf("%s for %q: %s", ref, user, got)
				}
			}
		}
		if _, err := credential.Own(context.Background(), s, "local_token"); err == nil {
			t.Error("a credential was read as one of the collector's own secrets")
		}
	}
	for want, s := range map[string]*Source{"spool": h.open(nil), "other:spool_key": noFile} {
		if v, err := credential.Own(context.Background(), s, "spool_key"); err != nil || v.Reveal() != want {
			t.Errorf("own secret, want %s: %v", want, err)
		}
	}
}

func TestForTiesACredentialToOnePart(t *testing.T) {
	h := newHost(t)
	r := &fakeReader{values: map[string]string{"api_token": "vault"}}
	h.setup(strings.Replace(hashi, `"token"}`, `"token","for":"adapter:fleet"}`, 1))
	s := h.open(r)
	for user, want := range map[string]string{
		"adapter:fleet": "vault", "adapter:fleet2": "other use", "adapter:": "other use", "": "other use",
		credential.UserCT: "other use", credential.UserProxy: "other use", credential.UserReceiver: "other use",
	} {
		if got := get(credential.For(s, user), "api_token"); got != want {
			t.Errorf("%q: %s, want %s", user, got, want)
		}
	}
	if len(r.reads) != 1 {
		t.Errorf("reads: %v", r.reads)
	}
}

func TestWithoutACredentialFile(t *testing.T) {
	h := host{t: t, dir: t.TempDir()}
	r := &fakeReader{values: map[string]string{"api_token": "vault"}}
	if got := get(Open(h.dir, Env{}, nil, credential.None{}, r), "api_token"); got != "none" {
		t.Errorf("nothing set up: %s", got)
	}
	h.setup(azureMI)
	s := Open(h.dir, Env{}, nil, fakeSource{}, r)
	for ref, want := range map[string]string{"api_token": "vault", "local_token": "other:local_token"} {
		if got := get(s, ref); got != want {
			t.Errorf("%s: %s, want %s", ref, got, want)
		}
	}
}

func TestReadFileRefusesALargeFile(t *testing.T) {
	h := host{t: t, dir: t.TempDir()}
	h.setup(hashi + strings.Repeat(" ", MaxFile))
	if _, err := Load(h.dir, Env{}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("installed: %v", err)
	}
	if _, err := ReadFile(filepath.Join(h.dir, FileName), Env{}); err == nil || !strings.Contains(err.Error(), "larger than 256 KiB") {
		t.Errorf("the admin's file: %v", err)
	}
}
