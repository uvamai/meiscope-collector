//go:build !devcredentials

package main

// unenrolledSubmitAllowed: release builds send observations to the core
// only with the collector certificate, over the connection pinned at
// enrolment. With no identity in the state directory run, adapter run and
// ct-poll refuse to submit (errNotEnrolled); a dry run still works.
const unenrolledSubmitAllowed = false
