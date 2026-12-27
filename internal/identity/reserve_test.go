package identity_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
)

// TestCheckHandOverReportsAFailedWrite: a state directory whose file system
// is full is found out by the check, before the code is spent. The probe is
// at least as large as an identity that was really saved, so a file system
// with less room than that cannot pass, and it is gone afterwards.
func TestCheckHandOverReportsAFailedWrite(t *testing.T) {
	_, saved := enrolled(t, enroltest.NewCore(t))
	ents, err := besidesTheLock(saved)
	if err != nil {
		t.Fatal(err)
	}
	var identitySize int64
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		identitySize += fi.Size()
	}
	if len(ents) != len(identityFiles) || identitySize == 0 {
		t.Fatalf("the saved identity: %v, %d bytes", ents, identitySize)
	}

	dir := filepath.Join(t.TempDir(), "state")
	var probed []int64
	restore := identity.FailRename(func(root *os.Root, tmp string) error {
		fi, err := root.Stat(tmp)
		if err != nil {
			t.Errorf("the probe: %v", err)
			return err
		}
		probed = append(probed, fi.Size())
		return syscall.ENOSPC
	})
	err = identity.CheckHandOver(dir)
	restore()
	if !errors.Is(err, syscall.ENOSPC) || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("a failed write: %v, want ENOSPC and that the code was not used", err)
	}
	if len(probed) != 1 || probed[0] < identitySize {
		t.Fatalf("probes of %v bytes, want one of at least the %d of a saved identity", probed, identitySize)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("the check left %v behind (%v)", ents, err)
	}
}

// TestCheckHandOverNeedsTheOwner: with the owner of the directory unknown,
// the files would stay with root and the service could not read them. The
// check stops before the code is used.
func TestCheckHandOverNeedsTheOwner(t *testing.T) {
	restore := identity.FailHandOver(syscall.EIO)
	defer restore()
	dir := t.TempDir()
	if err := identity.CheckHandOver(dir); !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "The enrolment code was not used") {
		t.Fatalf("check: %v, want EIO and that the code was not used", err)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("the check left %v behind (%v)", ents, err)
	}
}
