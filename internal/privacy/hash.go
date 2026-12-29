package privacy

import "github.com/uvamai/meiscope-collector/internal/hostmask"

// The hash methods of a key are for "privacy lookup", which hashes names for a
// person. They are the same hashes that sending makes, so what the command
// prints is the form a name takes on the wire. The raw key never leaves this
// package: only it may hash (see TestOnlyThisPackageHashes).

// HashHost returns the hash of a host name or address as in the host field of
// a probe observation.
func (k Key) HashHost(host string) (string, error) { return hostmask.Hash(k.bytes(), host) }

// HashAdapterHost returns the hash of the host of a store or file target.
func (k Key) HashAdapterHost(host string) (string, error) {
	return hostmask.HashAdapterHost(k.bytes(), host)
}

// HashPath returns the hash of a file path on the clear host.
func (k Key) HashPath(host, path string) (string, error) {
	return hostmask.HashPath(k.bytes(), host, path)
}

// MaskStore returns the masked form of a store locator on the clear host.
func (k Key) MaskStore(host, store string) (string, error) {
	return hostmask.MaskStore(k.bytes(), host, store)
}

// IsHostHash reports whether s has the form of a host hash. It is for the
// hashes a person passes to "privacy lookup", which are the ones the portal
// shows for host names.
func IsHostHash(s string) bool { return hostmask.IsHashed(s) }
