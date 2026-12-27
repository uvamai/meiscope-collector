//go:build unix

package fulldisk_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/fsutil/fulldisk"
)

// TestFillOnAFullDisk: every single block that gets free is taken, however
// many pieces the filler has by then, and the disk is really full afterwards.
func TestFillOnAFullDisk(t *testing.T) {
	const blocks = 40
	for _, mount := range fulldisk.Dirs(t) {
		for holes := range 8 {
			t.Run(filepath.Base(mount)+"/"+strconv.Itoa(holes), func(t *testing.T) {
				dir := fulldisk.Temp(t, mount)
				small := filepath.Join(dir, "small")
				if err := os.Mkdir(small, 0o700); err != nil {
					t.Fatal(err)
				}
				name := func(i int) string { return filepath.Join(small, strconv.Itoa(i)) }
				for i := range blocks {
					if err := os.WriteFile(name(i), make([]byte, 512), 0o600); err != nil {
						t.Fatal(err)
					}
					fulldisk.Sync(t, name(i)) // its block is chosen now
				}
				free := func(i int) {
					if err := os.Remove(name(i)); err != nil {
						t.Fatal(err)
					}
				}
				// Each hole is one more piece of the filler.
				for i := range holes {
					free(2 * i)
				}
				fulldisk.Sync(t, small)
				take := fulldisk.Fill(t, dir)
				for i := 2 * holes; i < blocks; i += 2 {
					free(i)
					fulldisk.TakeFreed(t, take, small)
					if err := os.WriteFile(filepath.Join(dir, "one more"), []byte("x"), 0o600); err == nil {
						t.Fatalf("there is room after block %d", i)
					}
				}
			})
		}
	}
}
