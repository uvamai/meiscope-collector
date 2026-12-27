package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/credential"
)

// defaultStore is a host without settings for the credential file. call runs a
// credential command there.
func defaultStore(t *testing.T) (state string, call func(stdin string, args ...string) (string, error)) {
	t.Helper()
	state = filepath.Join(t.TempDir(), "state")
	return state, func(stdin string, args ...string) (string, error) {
		var out, errb bytes.Buffer
		err := credentialCmd(context.Background(), args, strings.NewReader(stdin), &out, &errb, envOf(map[string]string{envStateDir: state}))
		return out.String(), err
	}
}

// TestCredentialsWithoutSettings: the files are in the state directory, and
// each step says where, because a command started with sudo does not see the
// settings of the service.
func TestCredentialsWithoutSettings(t *testing.T) {
	state, call := defaultStore(t)
	file := filepath.Join(state, "credentials.age")
	get := func() (string, error) {
		src, err := defaultCredentialSource(envOf(map[string]string{envStateDir: state}))
		if err != nil {
			t.Fatal(err)
		}
		s, err := src.Get(context.Background(), "api_token")
		return s.Reveal(), err
	}
	none := func(when string) {
		t.Helper()
		if _, ok, err := fileSource(envOf(map[string]string{envStateDir: state})); ok || err != nil {
			t.Errorf("%s: a credential file: %t, %v", when, ok, err)
		}
	}
	none("no state directory")
	if _, err := call("v\n", "set", "api_token"); err == nil || !strings.Contains(err.Error(), "credential init") {
		t.Errorf("set before init: %v", err)
	}
	if out, err := call("", "init"); err != nil || !strings.Contains(out, filepath.Join(state, "credentials-key.txt")) {
		t.Fatalf("init: %v, %s", err, out)
	}
	none("only the key") // nothing stored: the same as no credential
	if _, err := call("", "list"); err == nil || !strings.Contains(err.Error(), file) {
		t.Errorf("list before set: %v", err)
	}
	if out, err := call("v1\n", "set", "api_token"); err != nil || !strings.Contains(out, "in "+file) {
		t.Fatalf("set: %v, %s", err, out)
	}
	if v, err := get(); err != nil || v != "v1" {
		t.Errorf("%q, %v", v, err)
	}
	// A credential file without its key is damage, not "no credential".
	key := filepath.Join(state, "credentials-key.txt")
	if err := os.Rename(key, key+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := get(); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("without the key: %v", err)
	}
	if err := os.Rename(key+".away", key); err != nil {
		t.Fatal(err)
	}
	if out, err := call("", "delete", "api_token"); err != nil || !strings.Contains(out, "in "+file) {
		t.Errorf("delete: %v, %s", err, out)
	}
}

// TestSettingsComeBeforeTheStateDirectory: with settings, the files in the
// state directory are not looked at, also when the named ones are missing.
func TestSettingsComeBeforeTheStateDirectory(t *testing.T) {
	state, call := defaultStore(t)
	for _, c := range [][]string{{"init"}, {"set", "api_token"}} {
		if _, err := call("v1\n", c...); err != nil {
			t.Fatal(err)
		}
	}
	other := t.TempDir()
	src, ok, err := fileSource(envOf(map[string]string{envStateDir: state, envCredentialFile: filepath.Join(other, "a"), envCredentialKey: filepath.Join(other, "b")}))
	if err != nil || !ok || src.Path != filepath.Join(other, "a") || src.IdentityPath != filepath.Join(other, "b") {
		t.Errorf("%+v, %t, %v", src, ok, err)
	}
	for _, k := range []string{envCredentialFile, envCredentialKey} {
		if _, _, err := fileSource(envOf(map[string]string{envStateDir: state, k: filepath.Join(other, "a")})); err == nil {
			t.Errorf("only %s: no error", k)
		}
	}
}

// TestAStateDirectoryThatCannotBeLookedInto is not "no credentials".
func TestAStateDirectoryThatCannotBeLookedInto(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "state\x00dir")
	if _, err := defaultCredentialSource(envOf(map[string]string{envStateDir: bad})); err == nil || !strings.Contains(err.Error(), "credential file") {
		t.Errorf("%v", err)
	}
}

// asked is standard input that a command must not read.
type asked struct{ t *testing.T }

func (a asked) Read([]byte) (int, error) { a.t.Error("the value was asked for"); return 0, io.EOF }

// TestKeysOfTheCollectorAreNotTyped: the command refuses them before it asks
// for a value.
func TestKeysOfTheCollectorAreNotTyped(t *testing.T) {
	getenv := envOf(map[string]string{envStateDir: t.TempDir()})
	for ref, want := range map[string]string{
		credential.RefHostnameKey: "reserved", credential.RefHostnameKeyPrevious: "reserved", credential.RefSignInMarkKey: "reserved",
		"Bad Ref": "invalid credential reference",
	} {
		if err := credentialCmd(context.Background(), []string{"set", ref}, asked{t}, io.Discard, io.Discard, getenv); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", ref, err)
		}
	}
}

// TestTheUnitWritesNoMemoryImage: one would hold the private key and the
// credentials.
func TestTheUnitWritesNoMemoryImage(t *testing.T) {
	b, err := os.ReadFile(repoFile("packaging", "systemd", "meiscope-collector.service"))
	if err != nil {
		t.Fatal(err)
	}
	_, service, _ := strings.Cut(string(b), "[Service]")
	service, _, _ = strings.Cut(service, "[Install]")
	if !slices.Contains(strings.Fields(service), "LimitCORE=0") {
		t.Error("LimitCORE=0 is missing in [Service]")
	}
}
