package privacy

import "testing"

// TestKeyHashesMatchTheVectors: the hashes a key prints for a name, path or
// store are exactly the hashes the same values take on the wire, which the
// vectors of package hostmask pin. This is the promise behind "privacy lookup":
// what it prints is what the portal shows.
func TestKeyHashesMatchTheVectors(t *testing.T) {
	k, v := publicExample(), vectors(t)
	for _, c := range v.Hosts {
		for _, in := range c.Inputs {
			if h, err := k.HashHost(in); err != nil || h != c.Hash {
				t.Errorf("HashHost(%q) = %q, %v; want %q", in, h, err, c.Hash)
			}
		}
	}
	for _, c := range v.AdapterHosts {
		for _, in := range c.Inputs {
			if h, err := k.HashAdapterHost(in); err != nil || h != c.Hash {
				t.Errorf("HashAdapterHost(%q) = %q, %v; want %q", in, h, err, c.Hash)
			}
		}
	}
	for _, c := range v.Paths {
		if h, err := k.HashPath(c.Host, c.Path); err != nil || h != c.Hash {
			t.Errorf("HashPath(%q, %q) = %q, %v; want %q", c.Host, c.Path, h, err, c.Hash)
		}
	}
	for _, c := range v.Stores {
		if h, err := k.MaskStore(c.Host, c.Store); err != nil || h != c.Masked {
			t.Errorf("MaskStore(%q, %q) = %q, %v; want %q", c.Host, c.Store, h, err, c.Masked)
		}
	}
}
