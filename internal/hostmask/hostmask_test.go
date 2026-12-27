package hostmask

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

type hostVector struct {
	Inputs    []string `json:"inputs"`
	Canonical string   `json:"canonical"`
	Hash      string   `json:"hash"`
}

type vectorFile struct {
	About           string       `json:"about"`
	Key             string       `json:"key"`
	K2              string       `json:"k2"`
	KeyID           string       `json:"key_id"`
	KeyText         string       `json:"key_text"`
	Hosts           []hostVector `json:"hosts"`
	RefusedWithHash []struct {
		Input     string `json:"input"`
		Canonical string `json:"canonical"`
		Hash      string `json:"hash"`
	} `json:"refused_with_hash"`
	AdapterHosts []hostVector `json:"adapter_hosts"`
	Paths        []struct {
		Host string `json:"host"`
		Path string `json:"path"`
		Hash string `json:"hash"`
	} `json:"paths"`
	Stores []struct {
		Host   string `json:"host"`
		Store  string `json:"store"`
		Masked string `json:"masked"`
	} `json:"stores"`
	ClearStoreParts []string        `json:"clear_store_parts"`
	RefusedHosts    []string        `json:"refused_hosts"`
	NoNames         []string        `json:"addresses_that_are_no_name"`
	NotHashed       []string        `json:"not_hashed"`
	NotMaskedStores []string        `json:"not_masked_stores"`
	Fields          json.RawMessage `json:"fields"` // package privacy reads them
}

func vectors(t testing.TB) (vectorFile, []byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(v.Key)
	if err != nil {
		t.Fatal(err)
	}
	// An empty list would pass every loop below.
	for name, n := range map[string]int{
		"hosts": len(v.Hosts), "refused_with_hash": len(v.RefusedWithHash), "adapter_hosts": len(v.AdapterHosts),
		"paths": len(v.Paths), "stores": len(v.Stores), "clear_store_parts": len(v.ClearStoreParts), "refused_hosts": len(v.RefusedHosts),
		"addresses_that_are_no_name": len(v.NoNames), "not_hashed": len(v.NotHashed), "not_masked_stores": len(v.NotMaskedStores),
	} {
		if n == 0 {
			t.Fatalf("no vectors in %s", name)
		}
	}
	return v, key
}

func TestHostVectors(t *testing.T) {
	v, key := vectors(t)
	for _, c := range v.Hosts {
		for _, in := range c.Inputs {
			got, err := Hash(key, in)
			if err != nil || got != c.Hash || Canonical(in) != c.Canonical {
				t.Errorf("%q: %s, %v, canonical %q; want %s, canonical %q", in, got, err, Canonical(in), c.Hash, c.Canonical)
			}
			if !IsHashed(got) || Canonical(got) != got {
				t.Errorf("%q: the hash is not taken for one, or not canonical", in)
			}
		}
	}
	for _, c := range v.RefusedWithHash {
		if got := hashHost(key, c.Input); got != c.Hash || Canonical(c.Input) != c.Canonical {
			t.Errorf("%q: %s, canonical %q", c.Input, got, Canonical(c.Input))
		}
		if _, err := Hash(key, c.Input); !errors.Is(err, ErrBadHost) {
			t.Errorf("%q: %v, want ErrBadHost", c.Input, err)
		}
	}
}

func TestAdapterHostVectors(t *testing.T) {
	v, key := vectors(t)
	k2 := adapterKey(key)
	if hex.EncodeToString(k2) != v.K2 {
		t.Errorf("adapter key %x, want %s", k2, v.K2)
	}
	for _, c := range v.AdapterHosts {
		for _, in := range c.Inputs {
			got, err := HashAdapterHost(key, in)
			if err != nil || got != c.Hash || !IsHashed(got) {
				t.Errorf("%q: %s, %v; want %s", in, got, err, c.Hash)
			}
			if probed, err := Hash(key, in); err != nil || probed == got {
				t.Errorf("%q: the probed host has the hash of the adapter host (%v)", in, err)
			}
		}
	}
}

func TestPathVectors(t *testing.T) {
	v, key := vectors(t)
	for _, c := range v.Paths {
		got, err := HashPath(key, c.Host, c.Path)
		if err != nil || got != c.Hash || !IsForm(PathPrefix, got) {
			t.Errorf("%q on %q: %s, %v; want %s", c.Path, c.Host, got, err, c.Hash)
		}
		if up, err := HashPath(key, c.Host, strings.ToUpper(c.Path)); err != nil || up == got {
			t.Errorf("%q: the case of a path does not count (%v)", c.Path, err)
		}
	}
}

func TestStoreVectors(t *testing.T) {
	v, key := vectors(t)
	for _, c := range v.Stores {
		got, err := MaskStore(key, c.Host, c.Store)
		if err != nil || got != c.Masked || !StoreMasked(got) {
			t.Errorf("%q on %q: %s, %v; want %s", c.Store, c.Host, got, err, c.Masked)
		}
		// Nothing is hashed for a host that is a hash already.
		if again, err := MaskStore(key, v.Hosts[0].Hash, got); got != c.Store && !errors.Is(err, ErrBadHost) {
			t.Errorf("%q masked twice: %s, %v", c.Store, again, err)
		}
	}
	if !slices.Equal(clearStoreParts, v.ClearStoreParts) {
		t.Errorf("readable store parts %q, want %q", clearStoreParts, v.ClearStoreParts)
	}
	for _, w := range v.ClearStoreParts {
		for _, s := range []string{w, strings.ToUpper(w)} {
			if got, err := MaskStore(key, "web01", s); err != nil || got != s || !StoreMasked(s) {
				t.Errorf("%q: %q, %v; it stays readable", s, got, err)
			}
		}
	}
	for _, s := range v.NotMaskedStores {
		if StoreMasked(s) {
			t.Errorf("%q is taken for a masked store", s)
		}
		if got, err := MaskStore(key, "web01", s); s != "" && (err != nil || !StoreMasked(got)) {
			t.Errorf("%q: masked to %q, %v", s, got, err)
		}
	}
}

// The short name of a key and its text form are written in the vector file
// for programs that show or move a key; this repeats their definition.
func TestKeyVectors(t *testing.T) {
	v, key := vectors(t)
	if id := encode(mac(key, "\x00meiscope-key-id-v1")[:10]); id != v.KeyID {
		t.Errorf("key id %s, want %s", id, v.KeyID)
	}
	check := sha256.Sum256([]byte("meiscope-key-export-v1\x00" + string(key)))
	if text := "mck1:" + encode(append(slices.Clone(key), check[:4]...)); text != v.KeyText {
		t.Errorf("key text %s, want %s", text, v.KeyText)
	}
}

func TestRefusedHosts(t *testing.T) {
	v, key := vectors(t)
	long := strings.Repeat("a", 63)
	atLimit := strings.Join([]string{long, long, long, strings.Repeat("a", 61)}, ".") // 253
	refused := append(slices.Clone(v.RefusedHosts), long+"a", atLimit+"a", "web\xff01", "fe80::1%"+long+"a")
	for _, h := range refused {
		if err := CheckHost(h); !errors.Is(err, ErrBadHost) {
			t.Errorf("CheckHost(%q) = %v", h, err)
		}
		if err := CheckName(h); !errors.Is(err, ErrBadName) {
			t.Errorf("CheckName(%q) = %v", h, err)
		}
		for name, f := range map[string]func() (string, error){
			"Hash":            func() (string, error) { return Hash(key, h) },
			"HashAdapterHost": func() (string, error) { return HashAdapterHost(key, h) },
			"HashPath":        func() (string, error) { return HashPath(key, h, "/a") },
			"MaskStore":       func() (string, error) { return MaskStore(key, h, "a") },
		} {
			if got, err := f(); got != "" || !errors.Is(err, ErrBadHost) {
				t.Errorf("%s with host %q: %q, %v", name, h, got, err)
			}
		}
	}
	for _, h := range v.NoNames {
		if CheckHost(h) != nil || !errors.Is(CheckName(h), ErrBadName) {
			t.Errorf("%q is an address and no name", h)
		}
	}
	for _, h := range []string{long, atLimit, atLimit + ".", "*", "a_b", "a-b", "9", "fe80::1%" + long, "fe80::1%br-lan.2:0"} {
		if err := CheckHost(h); err != nil {
			t.Errorf("CheckHost(%q) = %v", h, err)
		}
	}
	for _, h := range []string{long, atLimit, atLimit + ".", "*", "192.0.2.10", "192.0.2.010"} {
		if err := CheckName(h); err != nil {
			t.Errorf("CheckName(%q) = %v", h, err)
		}
	}
}

func TestPathAndStoreLimits(t *testing.T) {
	_, key := vectors(t)
	for _, p := range []string{"/", "/" + strings.Repeat("a", 4095), `C:\Program Files\café\a.pfx`} {
		if _, err := HashPath(key, "web01", p); err != nil {
			t.Errorf("a path of %d bytes: %v", len(p), err)
		}
	}
	for _, p := range []string{"", "/" + strings.Repeat("a", 4096), "/a\x00b", "/a\nb", "/a\x7f", "/a\xff"} {
		if got, err := HashPath(key, "web01", p); got != "" || !errors.Is(err, ErrBadPath) {
			t.Errorf("a path of %d bytes: %q, %v", len(p), got, err)
		}
	}
	for _, s := range []string{"", strings.Repeat("a", 513), "a\x00b", "a\nb", "a\x7f", "a\xff"} {
		if got, err := MaskStore(key, "web01", s); got != "" || !errors.Is(err, ErrBadStore) {
			t.Errorf("a store of %d bytes: %q, %v", len(s), got, err)
		}
	}
	// Nine hashed parts and their slashes are 9*55 + 8 = 503 bytes; "/other"
	// and "/my" fill up to 509 and 512.
	nine := strings.TrimSuffix(strings.Repeat("x/", 9), "/")
	for store, want := range map[string]int{strings.Repeat("a", 512): 55, nine: 503, nine + "/my/other": 512, "ca/" + nine + "/other": 512} {
		if got, err := MaskStore(key, "web01", store); err != nil || len(got) != want {
			t.Errorf("a store that becomes %d bytes: %d, %v", want, len(got), err)
		}
	}
	// The check has the same limit: 512 bytes of words, and one part more.
	words := strings.Repeat("my/", 169) + "users"
	for s, want := range map[string]bool{words: true, words + "/my": false, strings.Repeat("my/", 200) + "my": false} {
		if StoreMasked(s) != want {
			t.Errorf("StoreMasked of %d bytes: %v", len(s), !want)
		}
	}
	for _, s := range []string{nine + "/system/my", nine + "/x"} {
		if got, err := MaskStore(key, "web01", s); got != "" || !errors.Is(err, ErrLongMask) {
			t.Errorf("a store that becomes too long: %d bytes, %v", len(got), err)
		}
	}
}

func TestShortKey(t *testing.T) {
	for n, want := range map[int]error{0: ErrShortKey, 31: ErrShortKey, 32: nil, 65: nil} {
		key := make([]byte, n)
		for name, f := range map[string]func() (string, error){
			"Hash":            func() (string, error) { return Hash(key, "web01") },
			"HashAdapterHost": func() (string, error) { return HashAdapterHost(key, "web01") },
			"HashPath":        func() (string, error) { return HashPath(key, "web01", "/a") },
			"MaskStore":       func() (string, error) { return MaskStore(key, "web01", "posix/system") },
		} {
			if _, err := f(); !errors.Is(err, want) {
				t.Errorf("%s with a key of %d bytes: %v", name, n, err)
			}
		}
	}
}

func TestIsForm(t *testing.T) {
	v, _ := vectors(t)
	for _, s := range v.NotHashed {
		if IsHashed(s) {
			t.Errorf("%q is taken for a hashed host", s)
		}
	}
	// The last character holds one bit of the hash and four that must be
	// zero, so 2 of its 32 values are a spelling of some hash.
	good, n := v.Hosts[0].Hash, 0
	for _, c := range "abcdefghijklmnopqrstuvwxyz234567" {
		if IsHashed(good[:len(good)-1] + string(c)) {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d spellings of the last character, want 2", n)
	}
	// Each prefix is its own form.
	forms := []string{good, v.Paths[0].Hash, v.Stores[0].Masked}
	for i, prefix := range []string{Prefix, PathPrefix, StorePrefix} {
		for j, s := range forms {
			if IsForm(prefix, s) != (i == j) {
				t.Errorf("IsForm(%q, %q) = %v", prefix, s, IsForm(prefix, s))
			}
		}
	}
}

// The same text as host, path and store part, on two hosts and under two
// keys, never gives the same hash twice.
func TestHashesDiffer(t *testing.T) {
	_, key := vectors(t)
	other := bytes.Repeat([]byte{0xff}, MinKeyBytes)
	seen := map[string]string{}
	for keyName, k := range map[string][]byte{"key": key, "other key": other} {
		for _, host := range []string{"web01", "web02"} {
			for form, f := range map[string]func() (string, error){
				"host":         func() (string, error) { return Hash(k, host) },
				"adapter host": func() (string, error) { return HashAdapterHost(k, host) },
				"path":         func() (string, error) { return HashPath(k, host, "web01") },
				"store part":   func() (string, error) { return MaskStore(k, host, "web01") },
			} {
				h, err := f()
				if err != nil {
					t.Fatal(err)
				}
				what := form + " on " + host + " with " + keyName
				_, body, _ := strings.Cut(h, ":")
				if before := seen[body]; before != "" {
					t.Errorf("%s has the hash of %s", what, before)
				}
				seen[body] = what
			}
		}
	}
}

// No error text holds the refused value or the key.
func TestErrorsQuoteNothing(t *testing.T) {
	const marker = "zqxjmarker"
	key := []byte(strings.Repeat(marker, 4))
	bad := marker + " " + marker
	var errs []error
	add := func(_ string, err error) { errs = append(errs, err) }
	add("", CheckHost(bad))
	add("", CheckHost("fe80::1%"+bad))
	add("", CheckName(bad))
	add(Hash(key, bad))
	add(Hash([]byte(marker), marker))
	add(HashAdapterHost(key, bad))
	add(HashAdapterHost([]byte(marker), marker))
	add(HashPath(key, bad, "/"+marker))
	add(HashPath(key, marker, "/"+marker+"\n"))
	add(MaskStore(key, bad, marker))
	add(MaskStore(key, marker, marker+"\n"))
	add(MaskStore(key, marker, strings.Repeat(marker+"/", 12)))
	for i, err := range errs {
		if err == nil {
			t.Errorf("case %d: no error", i)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("case %d: the error quotes a value", i)
		}
	}
}
