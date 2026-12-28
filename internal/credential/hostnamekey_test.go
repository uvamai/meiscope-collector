package credential

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeepHostnameKey: the key is added beside everything that is in the file,
// also what this version does not know, and never replaces another one.
func TestKeepHostnameKey(t *testing.T) {
	f := newStore(t)
	keep := func(text string) error {
		return f.WithLock(context.Background(), true, func(l *Locked) error { return l.KeepHostnameKey(text) })
	}
	others := map[string]string{
		"api_token": "one", RefBufferKey: "two", RefHostnameKeyPrevious: "three", RefSignInMarkKey: "four",
		"empty_one": "", "#a later entry": "five", vaultNamesEntry: `["from_vault"]`,
	}
	if err := f.WithLock(context.Background(), true, func(l *Locked) error {
		return l.change(true, func(m map[string]string) error { maps.Copy(m, others); return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if err := keep(""); err == nil {
		t.Error("an empty key was stored")
	}
	for _, c := range []struct {
		text string
		err  error
	}{{"key-1", nil}, {"key-1", nil}, {"key-2", ErrOtherHostnameKey}} {
		if err := keep(c.text); !errors.Is(err, c.err) {
			t.Errorf("%s: %v", c.text, err)
		}
		got, err := f.load()
		if err != nil {
			t.Fatal(err)
		}
		if got[RefHostnameKey] != "key-1" {
			t.Errorf("%s: the key is %q", c.text, got[RefHostnameKey])
		}
		delete(got, RefHostnameKey)
		if !maps.Equal(got, others) {
			t.Errorf("%s: the others are %q", c.text, got)
		}
	}
	// The way for a person stays closed.
	if err := f.Set(RefHostnameKey, "key-1"); !errors.Is(err, ErrReserved) {
		t.Errorf("credential set: %v", err)
	}
}

// TestChangeHostnameKeys: the two keys are what edit makes of them, an empty one
// is gone, and everything else stays, also what this version does not know.
func TestChangeHostnameKeys(t *testing.T) {
	f := newStore(t)
	change := func(create bool, edit func(*HostnameKeys)) error {
		return f.WithLock(context.Background(), create, func(l *Locked) error { return l.ChangeHostnameKeys(create, edit) })
	}
	if err := change(false, func(*HostnameKeys) { t.Error("asked without a file") }); !errors.Is(err, ErrNoFile) {
		t.Errorf("no file: %v", err)
	}
	others := map[string]string{
		"api_token": "one", RefBufferKey: "two", RefSignInMarkKey: "four",
		"empty_one": "", "#a later entry": "five", vaultNamesEntry: `not a list`,
	}
	if err := change(true, func(k *HostnameKeys) { k.Key = NewSecret("key-1") }); err != nil {
		t.Fatal(err)
	}
	if err := f.WithLock(context.Background(), false, func(l *Locked) error {
		return l.change(false, func(m map[string]string) error { maps.Copy(m, others); return nil })
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name          string
		edit          func(*HostnameKeys)
		key, previous string
	}{
		{"nothing", func(*HostnameKeys) {}, "key-1", ""},
		{"a new one", func(k *HostnameKeys) { k.Key, k.Previous = NewSecret("key-2"), k.Key }, "key-2", "key-1"},
		{"set aside", func(k *HostnameKeys) { k.Key, k.Previous = Secret{}, k.Key }, "", "key-2"},
		{"both gone", func(k *HostnameKeys) { *k = HostnameKeys{} }, "", ""},
	} {
		if err := change(false, c.edit); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, err := f.load()
		if err != nil {
			t.Fatal(err)
		}
		_, has := got[RefHostnameKey]
		_, hasPrevious := got[RefHostnameKeyPrevious]
		if got[RefHostnameKey] != c.key || got[RefHostnameKeyPrevious] != c.previous || has != (c.key != "") || hasPrevious != (c.previous != "") {
			t.Errorf("%s: %q and %q", c.name, got[RefHostnameKey], got[RefHostnameKeyPrevious])
		}
		delete(got, RefHostnameKey)
		delete(got, RefHostnameKeyPrevious)
		if !maps.Equal(got, others) {
			t.Errorf("%s: the others are %q", c.name, got)
		}
	}
}

// TestNothingWasStoredYet: who stores the first credential without the first step
// is told that step, and not to look for a backup.
func TestNothingWasStoredYet(t *testing.T) {
	dir := t.TempDir()
	f := FileSource{Path: filepath.Join(dir, DefaultFile), IdentityPath: filepath.Join(dir, DefaultKeyFile)}
	if err := f.Set("api_token", "one"); !errors.Is(err, ErrNotBegun) || strings.Contains(err.Error(), "backup") {
		t.Errorf("%v", err)
	}
}
