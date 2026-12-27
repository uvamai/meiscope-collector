package buffer_test

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// TestDamagedHeldRecordDoesNotStopTheBuffer: with one held observation, one bad
// byte in its record made Open fail and blame the key, although the
// observations that wait were fine (CUR1-4).
func TestDamagedHeldRecordDoesNotStopTheBuffer(t *testing.T) {
	core := newCore(t)
	dir, k, clk := t.TempDir(), key(t), clock.NewFake(t0)
	b := open(t, dir, k, clk, nil)
	mustEnqueue(t, b, obs(0))
	core.SetLocalStore(false)
	flush(t, b, noRetry(core, clk), 0)
	var held string
	size := 0
	for p, c := range snapshot(t, dir, "main.held") {
		if len(c) > size {
			held, size = p, len(c)
		}
	}
	mustEnqueue(t, b, endpoint(0))
	_ = b.Close()
	patch(t, held, int64(size-5), []byte{0xff, 0x00, 0xff})

	b = open(t, dir, k, clk, nil)
	if b.Depth() != 1 || b.Held() != 0 || b.Corrupt() != 1 {
		t.Fatalf("depth %d, held %d, corrupt %d", b.Depth(), b.Held(), b.Corrupt())
	}
	if res := flush(t, b, noRetry(core, clk), 0); res.Accepted != 1 {
		t.Fatalf("flush %+v", res)
	}
	mustEnqueue(t, b, obs(1)) // nothing is held any more
}

// TestFilesOfOldVersionsAreRefused: they are neither read nor changed, and
// nothing is written beside them.
func TestFilesOfOldVersionsAreRefused(t *testing.T) {
	for _, name := range []string{"buffer.log", "held.log"} {
		dir := t.TempDir()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("an old file"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshot(t, dir)
		_, err := buffer.Open(buffer.Options{Dir: dir, Policy: privacy.Full(), Key: key(t)})
		if err == nil || !strings.Contains(err.Error(), "another version") || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: %v", name, err)
		}
		after := snapshot(t, dir)
		maps.DeleteFunc(after, func(n string, _ []byte) bool { return filepath.Base(n) == statedir.DataLock })
		if !maps.EqualFunc(before, after, bytes.Equal) {
			t.Errorf("%s: the directory changed", name)
		}
	}
}
