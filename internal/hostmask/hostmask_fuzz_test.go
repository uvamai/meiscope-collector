package hostmask

import (
	"errors"
	"strings"
	"testing"
)

// FuzzHost checks the input check and the canonical form together: what is
// accepted has one canonical form without a NUL byte, and every spelling of
// it one hash; what is refused gets no hash.
func FuzzHost(f *testing.F) {
	v, key := vectors(f)
	for _, c := range v.Hosts {
		for _, in := range c.Inputs {
			f.Add(in)
		}
	}
	for _, h := range v.RefusedHosts {
		f.Add(h)
	}
	f.Add("fe80::1%ETH0.")
	f.Fuzz(func(t *testing.T, host string) {
		got, err := Hash(key, host)
		if (err == nil) != (CheckHost(host) == nil) {
			t.Fatalf("Hash: %v, CheckHost: %v", err, CheckHost(host))
		}
		if CheckName(host) == nil && err != nil {
			t.Fatal("a name that is not a host")
		}
		if err != nil {
			if got != "" || !errors.Is(err, ErrBadHost) {
				t.Fatalf("refused with %q, %v", got, err)
			}
			return
		}
		canonical := Canonical(host)
		for _, r := range canonical {
			if r <= ' ' || r > '~' {
				t.Fatalf("canonical form %q", canonical)
			}
		}
		if Canonical(canonical) != canonical || CheckHost(canonical) != nil {
			t.Fatalf("%q is not the canonical form of itself, or refused", canonical)
		}
		spellings := []string{canonical}
		if CheckName(host) == nil {
			spellings = append(spellings, strings.ToUpper(host), strings.ToLower(host), canonical+".")
		}
		for _, s := range spellings {
			if h, err := Hash(key, s); err != nil || h != got {
				t.Fatalf("%q and %q are one host: %s and %s, %v", host, s, got, h, err)
			}
		}
		if !IsHashed(got) || CheckHost(got) == nil {
			t.Fatalf("%q: not a hash, or taken for a clear host", got)
		}
	})
}

// FuzzMaskStore checks that a masked locator holds nothing but known words
// and hashes, keeps the number of its parts and stays as it is when it is
// masked again.
func FuzzMaskStore(f *testing.F) {
	v, key := vectors(f)
	for _, c := range v.Stores {
		f.Add(c.Host, c.Store)
		f.Add(c.Host, c.Masked)
	}
	for _, s := range v.NotMaskedStores {
		f.Add("web01", s)
	}
	f.Fuzz(func(t *testing.T, host, store string) {
		got, err := MaskStore(key, host, store)
		if err != nil {
			if got != "" {
				t.Fatalf("%v with a result", err)
			}
			return
		}
		if len(got) > maxStore || !StoreMasked(got) || strings.Count(got, "/") != strings.Count(store, "/") {
			t.Fatalf("%q masked to %q", store, got)
		}
		in := strings.Split(store, "/")
		for i, part := range strings.Split(got, "/") {
			if StoreMasked(in[i]) != (part == in[i]) {
				t.Fatalf("part %q became %q", in[i], part)
			}
		}
		if again, err := MaskStore(key, "", got); err != nil || again != got {
			t.Fatalf("masked twice: %q, %v", again, err)
		}
	})
}

// FuzzHashPath checks that every accepted path gives the form of a hashed
// path and every refused one nothing.
func FuzzHashPath(f *testing.F) {
	v, key := vectors(f)
	for _, c := range v.Paths {
		f.Add(c.Host, c.Path)
	}
	f.Add("web01", "/a\x00b")
	f.Fuzz(func(t *testing.T, host, path string) {
		got, err := HashPath(key, host, path)
		if err != nil {
			if got != "" || !errors.Is(err, ErrBadHost) && !errors.Is(err, ErrBadPath) {
				t.Fatalf("refused with %q, %v", got, err)
			}
			return
		}
		if !IsForm(PathPrefix, got) || strings.ContainsRune(path, 0) || CheckHost(host) != nil {
			t.Fatalf("%q", got)
		}
	})
}
