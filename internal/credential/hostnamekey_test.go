package credential

import (
	"context"
	"errors"
	"maps"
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
