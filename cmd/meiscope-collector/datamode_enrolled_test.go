package main

import (
	"context"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/platform"
)

// TestEnrolledReadsTheCoreDataMode: the enrolled service reads the core's answer
// from the header of the scope fetch, refuses to send and collect on
// metadata_only in clear mode, and resumes on full.
func TestEnrolledReadsTheCoreDataMode(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	rt := f.runtime(t, platform.Config{})
	ctx := context.Background()
	rt.loadMode(ctx) // as run does, before the scope fetch

	f.core.SetDataMode("metadata_only")
	if err := rt.scopes.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rt.dm.status(); got != "metadata_only" {
		t.Fatalf("core mode %q", got)
	}
	if rt.dm.sendRefusal() == nil {
		t.Fatal("a clear collector sends on metadata_only")
	}
	if rt.dm.collectingAllowed() {
		t.Fatal("a clear collector collects on metadata_only")
	}
	if st := rt.status(); st.Privacy.CoreMode != "metadata_only" {
		t.Fatalf("status %+v", st.Privacy)
	}

	f.core.SetDataMode("full")
	if err := rt.scopes.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if rt.dm.sendRefusal() != nil || !rt.dm.collectingAllowed() {
		t.Fatal("the collector did not resume on full")
	}
}

// TestEnrolledReadsServerTooOld: a successful answer without the header means
// the core is older than the header; nothing is sent in either mode.
func TestEnrolledReadsServerTooOld(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now().Truncate(time.Second)), 0)
	rt := f.runtime(t, platform.Config{})
	rt.loadMode(context.Background())
	f.core.SetDataMode("")
	if err := rt.scopes.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := rt.dm.status(); got != "server_too_old" {
		t.Fatalf("core mode %q", got)
	}
	if err := rt.dm.sendRefusal(); err == nil || err.Error() != modeServerTooOldMessage {
		t.Fatalf("refusal %v", err)
	}
}
