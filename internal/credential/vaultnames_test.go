package credential

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func setVaultNames(f FileSource, names []string) error {
	return f.WithLock(context.Background(), true, func(l *Locked) error { return l.SetVaultNames(names) })
}

func TestVaultNames(t *testing.T) {
	f := newStore(t)
	for _, ref := range []string{"api_token", "other_token"} {
		if err := f.Set(ref, "value of "+ref); err != nil {
			t.Fatal(err)
		}
	}
	if err := setVaultNames(f, []string{"api_token"}); err != nil {
		t.Fatal(err)
	}
	c, err := f.Contents()
	if err != nil || !slices.Equal(c.VaultNames, []string{"api_token"}) {
		t.Fatalf("mark: %v, %v", c.VaultNames, err)
	}
	if _, ok := c.Get("api_token"); ok {
		t.Error("the value is still in the file")
	}
	if v, ok := c.Get("other_token"); !ok || v.Reveal() != "value of other_token" {
		t.Error("another value is lost")
	}
	if s := fmt.Sprintf("%v %+v %#v", c, c, c); strings.Contains(s, "value of") {
		t.Errorf("contents print values: %s", s)
	}
	if refs, err := f.Refs(); err != nil || !slices.Equal(refs, []string{"other_token"}) {
		t.Errorf("list: %v, %v", refs, err)
	}
	_, getErr := f.Get(context.Background(), vaultNamesEntry)
	for what, err := range map[string]error{
		"get": getErr, "set": f.Set(vaultNamesEntry, "x"), "delete": f.Delete(vaultNamesEntry),
	} {
		if err == nil || !strings.Contains(err.Error(), "invalid credential reference") {
			t.Errorf("%s of the mark: %v", what, err)
		}
	}
	if err := f.Set("api_token", "typed again"); err == nil || !strings.Contains(err.Error(), "comes from the vault") {
		t.Errorf("a name of the vault was set: %v", err)
	}
	if err := errors.Join(f.Set("third_token", "v"), f.Delete("third_token")); err != nil {
		t.Fatal(err)
	}
	if c, err := f.Contents(); err != nil || len(c.VaultNames) != 1 {
		t.Errorf("another change lost the mark: %v", err)
	}
	if err := setVaultNames(f, nil); err != nil {
		t.Fatal(err)
	}
	if c, err := f.Contents(); err != nil || c.VaultNames != nil {
		t.Errorf("mark after its removal: %v, %v", c.VaultNames, err)
	}
}

// TestADamagedMarkIsAnError: without the list nobody knows which names come
// from the vault. A new list repairs it and keeps the values.
func TestADamagedMarkIsAnError(t *testing.T) {
	for _, v := range []string{"x", "null", `{"a":1}`, `[1]`} {
		f := newStore(t)
		err := f.WithLock(context.Background(), true, func(l *Locked) error {
			return l.change(true, func(m map[string]string) error {
				m[vaultNamesEntry], m["other_token"] = v, "kept"
				return nil
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Get(context.Background(), "other_token")
		if !errors.Is(err, ErrVaultNames) || !strings.Contains(err.Error(), "vault use") || !strings.Contains(err.Error(), "vault off") {
			t.Errorf("%s: %v", v, err)
		}
		if err := setVaultNames(f, []string{"api_token"}); err != nil {
			t.Fatal(err)
		}
		if got, err := f.Get(context.Background(), "other_token"); err != nil || got.Reveal() != "kept" {
			t.Errorf("%s: after the repair: %v", v, err)
		}
	}
}

// TestAFileThatCannotBeDecryptedSaysTheWayOut, and that way works.
func TestAFileThatCannotBeDecryptedSaysTheWayOut(t *testing.T) {
	f := newStore(t)
	if err := errors.Join(f.Set("api_token", "one"), os.WriteFile(f.Path, []byte("damaged"), 0o600)); err != nil {
		t.Fatal(err)
	}
	_, getErr := f.Get(context.Background(), "api_token")
	for what, err := range map[string]error{"get": getErr, "set": f.Set("api_token", "two"), "mark": setVaultNames(f, nil)} {
		if err == nil || !strings.Contains(err.Error(), "move both away") || !strings.Contains(err.Error(), "credential init") {
			t.Errorf("%s: %v", what, err)
		}
		// The steps take the hostname key away. Only this sentence keeps a
		// collector that had one from sending host names afterwards.
		if !strings.Contains(err.Error(), `If this collector was set up for metadata-only mode, or that setup was interrupted, its hostname key is lost too: do not start the service before "privacy rotate --key-lost" has worked, or "privacy init"`) {
			t.Errorf("%s: %v", what, err)
		}
	}
	err := errors.Join(os.Rename(f.Path, f.Path+".old"), os.Rename(f.IdentityPath, f.IdentityPath+".old"),
		InitIdentity(f.IdentityPath), f.Set("api_token", "two"))
	if v, getErr := f.Get(context.Background(), "api_token"); err != nil || getErr != nil || v.Reveal() != "two" {
		t.Errorf("after the steps: %v, %v", err, getErr)
	}
}

func TestDelete(t *testing.T) {
	f := newStore(t)
	for _, ref := range []string{"api_token", RefBufferKey, RefVaultSecretID, RefVaultClientSecret} {
		if err := f.Set(ref, "v"); err != nil {
			t.Fatal(err)
		}
	}
	for _, ref := range []string{RefHostnameKey, RefHostnameKeyPrevious, RefSignInMarkKey} {
		if err := f.Set(ref, "x"); !errors.Is(err, ErrReserved) {
			t.Errorf("a key only the collector makes was set: %s, %v", ref, err)
		}
	}
	for _, ref := range []string{RefHostnameKey, RefHostnameKeyPrevious, RefBufferKey, RefSignInMarkKey} {
		if err := f.Delete(ref); !errors.Is(err, ErrReserved) {
			t.Errorf("delete %s: %v", ref, err)
		}
	}
	for _, ref := range []string{"api_token", RefVaultSecretID, RefVaultClientSecret} {
		if err := f.Delete(ref); err != nil {
			t.Error(err)
		}
		if err := f.Delete(ref); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s deleted twice: %v", ref, err)
		}
	}
	// Only a mark is worth a new file.
	empty := newStore(t)
	if err := empty.Delete("api_token"); !errors.Is(err, ErrNoFile) {
		t.Errorf("delete without a file: %v", err)
	}
	if err := setVaultNames(empty, nil); !errors.Is(err, ErrNoFile) {
		t.Errorf("no mark without a file: %v", err)
	}
	if err := setVaultNames(empty, []string{"api_token"}); err != nil {
		t.Errorf("mark without a file: %v", err)
	}
}
