//go:build devcredentials

package main

// unenrolledSubmitAllowed: development builds (-tags devcredentials) may
// submit to a development or lab core from a host that is not enrolled,
// without a collector certificate and without a pinned CA, after a warning.
const unenrolledSubmitAllowed = true
