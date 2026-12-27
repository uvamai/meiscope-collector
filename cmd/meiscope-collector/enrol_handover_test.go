package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// enrolKeepsTheCode runs enrol on the state directory base/state and fails
// unless it stops, says that the code was not used, and asked the core
// nothing. It returns the error.
func enrolKeepsTheCode(t *testing.T, core *enroltest.Core, getenv func(string) string) error {
	t.Helper()
	_, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check")
	if err == nil || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("enrol: %v (%s), want an error that says the code was not used", err, errOut)
	}
	if n := core.Requests(enrol.EnrolPath); n != 0 {
		t.Fatalf("the core was asked %d times: the code was spent", n)
	}
	return err
}

// TestEnrolHoldsTheLockOfTheIdentityWhileTheCodeIsSpent: from the last check
// of the state directory until the identity is written nobody else gets the
// lock, so no other writer and no clean-up can make the code be spent for
// nothing. Afterwards the lock is free again.
func TestEnrolHoldsTheLockOfTheIdentityWhileTheCodeIsSpent(t *testing.T) {
	core := enroltest.NewCore(t)
	base := t.TempDir()
	getenv := enrolEnv(core, base)
	take := func() error {
		d, err := statedir.Open(getenv(envStateDir))
		if err != nil {
			return err
		}
		defer func() { _ = d.Close() }()
		l, err := d.Lock(context.Background(), identity.LockFile, statedir.Exclusive, 0)
		if err != nil {
			return err
		}
		return l.Unlock()
	}
	var asked atomic.Int32
	core.OnRequest = func(path string) {
		if path != enrol.EnrolPath {
			return
		}
		asked.Add(1)
		if err := take(); !errors.Is(err, statedir.ErrLocked) {
			t.Errorf("while the core is asked the lock is free: %v", err)
		}
	}
	if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_lock_check"); err != nil {
		t.Fatalf("%v (%s)", err, errOut)
	}
	if asked.Load() != 1 {
		t.Errorf("the core was asked %d times", asked.Load())
	}
	if err := take(); err != nil {
		t.Errorf("after enrol: %v", err)
	}
}

// TestEnrolWithoutTheLockKeepsTheCode: when the lock of the identity files
// cannot be taken, the core is not asked, and the same code works once it
// can.
func TestEnrolWithoutTheLockKeepsTheCode(t *testing.T) {
	core := enroltest.NewCore(t)
	base := t.TempDir()
	getenv := enrolEnv(core, base)
	inTheWay := filepath.Join(getenv(envStateDir), identity.LockFile)
	if err := os.MkdirAll(inTheWay, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := enrolKeepsTheCode(t, core, getenv); !strings.Contains(err.Error(), identity.LockFile) {
		t.Errorf("%v", err)
	}
	if err := os.Remove(inTheWay); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_handover_check"); err != nil {
		t.Fatalf("the same code afterwards: %v (%s)", err, errOut)
	}
}
