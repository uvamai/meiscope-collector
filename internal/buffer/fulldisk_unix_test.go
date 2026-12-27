//go:build unix

package buffer_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/fsutil/fulldisk"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// oneBatch lets a Flush deliver a single batch.
type oneBatch struct{ done bool }

var errLater = errors.New("later")

func (o *oneBatch) Submit(_ context.Context, obs []submit.Observation) (submit.Result, error) {
	if o.done {
		return submit.Result{}, errLater
	}
	o.done = true
	return submit.Result{Accepted: len(obs)}, nil
}

// TestDeliveryOnAFullDisk: on a disk that is really full, and on which another
// program takes every byte that gets free at once, everything in the buffer is
// delivered, batch by batch, also from streams that never delivered before.
func TestDeliveryOnAFullDisk(t *testing.T) {
	const streams, each = 6, 60
	for _, mount := range fulldisk.Dirs(t) {
		for name, delivered := range map[string]bool{"the first position": false, "a later position": true} {
			t.Run(filepath.Base(mount)+"/"+name, func(t *testing.T) {
				dir := fulldisk.Temp(t, mount)
				b := open(t, filepath.Join(dir, "buffer"), key(t), clock.NewFake(time.Now()), func(o *buffer.Options) {
					o.FreeSpace = func(string) (uint64, uint64, bool) { return 0, 0, false }
				})
				defer func() { _ = b.Close() }()
				var all []*buffer.Stream
				for i := range streams {
					s, err := b.Named(fmt.Sprintf("s%d", i))
					if err != nil {
						t.Fatal(err)
					}
					all = append(all, s)
					for j := range each {
						if err := s.Enqueue(context.Background(), []submit.Observation{obs(1000*i + j)}); err != nil {
							t.Fatal(err)
						}
					}
					if delivered {
						if _, err := s.Flush(context.Background(), &oneBatch{}, 1); !errors.Is(err, errLater) {
							t.Fatal(err)
						}
					}
				}
				taken := fulldisk.TakeAll(t, dir)
				failed := 0
				for range each {
					for _, s := range all {
						if _, err := s.Flush(context.Background(), &oneBatch{}, 1); err != nil && !errors.Is(err, errLater) {
							if failed++; failed == 1 {
								t.Log(err)
							}
						}
					}
				}
				left := 0
				for _, s := range all {
					left += s.Depth()
				}
				t.Logf("%d batches failed, %d of %d observations left; the other program took %d bytes meanwhile", failed, left, streams*each, taken())
				if failed+left > 0 {
					t.Fail()
				}
				// The last segments are gone, so the other program was at work.
				for end := time.Now().Add(10 * time.Second); taken() == 0; time.Sleep(time.Millisecond) {
					if time.Now().After(end) {
						t.Fatal("the other program took nothing")
					}
				}
			})
		}
	}
}
