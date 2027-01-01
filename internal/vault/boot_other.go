//go:build !linux

package vault

// systemClock: without a boot id, the time of day between processes and the
// monotonic clock within one. Setting the clock can then change a wait; the
// guide says so.
type systemClock = wallClock
