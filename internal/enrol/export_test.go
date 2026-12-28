package enrol

import "github.com/uvamai/meiscope-collector/internal/identity"

// CheckRenewedValidity exposes checkRenewedValidity to the tests.
var CheckRenewedValidity = checkRenewedValidity

// OnFlush replaces how a saved renewal and the identity are written out to the
// disk, until the returned function is called. Tests that use it must not run in
// parallel.
func OnFlush(saved, used func(*identity.Store) error) (restore func()) {
	a, b := flushRenewal, flushIdentity
	flushRenewal, flushIdentity = saved, used
	return func() { flushRenewal, flushIdentity = a, b }
}
