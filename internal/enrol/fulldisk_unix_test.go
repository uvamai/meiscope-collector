//go:build unix

package enrol_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/fsutil/fulldisk"
)

// TestRenewalOnAFullDisk: on a disk that is really full, a renewal succeeds
// with the reserve, whole or half, and does not without it. The reserve is there
// again afterwards, also when the new identity takes more room than the old one.
func TestRenewalOnAFullDisk(t *testing.T) {
	for _, mount := range fulldisk.Dirs(t) {
		for name, size := range map[string]int64{"whole": fsutil.ReserveSize, "half": fsutil.ReserveSize / 2, "half, one block more": fsutil.ReserveSize / 2, "none": 0} {
			t.Run(filepath.Base(mount)+"/"+name, func(t *testing.T) {
				core := enroltest.NewCore(t)
				clk := clock.NewFake(time.Now().Truncate(time.Second))
				core.SetNow(clk.Now)
				dir := fulldisk.Temp(t, mount)
				store, r := enrolledIn(t, filepath.Join(dir, "state"), core, clk)
				if _, err := r.Step(context.Background()); err != nil {
					t.Fatal(err)
				}
				if size == 0 {
					if err := os.Remove(reservePath(store)); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Truncate(reservePath(store), size); err != nil {
					t.Fatal(err)
				}
				take := fulldisk.Fill(t, dir)
				if strings.HasSuffix(name, "more") {
					// The old file gives its block away; the new one needs one.
					if err := os.Truncate(filepath.Join(store.Dir(), "identity.json"), 0); err != nil {
						t.Fatal(err)
					}
					fulldisk.Sync(t, dir)
					if n := take(); n == 0 {
						t.Fatal("no block got free")
					}
					fulldisk.Sync(t, dir)
				}
				old := store.NotAfter()
				clk.Advance(store.RenewAt().Sub(clk.Now()))
				_, err := r.Step(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if renewed := store.NotAfter().After(old); renewed != (size > 0) {
					t.Errorf("renewed: %t", renewed)
				}
				left, _ := filepath.Glob(filepath.Join(store.Dir(), ".*"))
				st, err := os.Stat(reservePath(store))
				present, perr := fsutil.ReservePresent(fsutil.OS{}, reservePath(store))
				if present != (size > 0) || perr != nil || len(left) > 0 {
					t.Errorf("the reserve is there: %t, %v; leftovers %v", present, perr, left)
				}
				if err == nil {
					t.Logf("the reserve has %d bytes", st.Size())
				}
			})
		}
	}
}
