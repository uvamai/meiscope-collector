package buffer_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

const envHolder = "TEST_BUFFER_HOLDER"

func lockOptions(dir string) buffer.Options {
	return buffer.Options{Dir: dir, Policy: privacy.Full(), Key: credential.NewSecret(strings.Repeat("\x05", buffer.KeySize)), Clock: clock.NewFake(t0)}
}

// TestTwoProcesses: while one process has the buffer, another one is refused
// at once and changes nothing. When the first is killed, the next one gets the
// buffer with everything in it.
func TestTwoProcesses(t *testing.T) {
	ctx := context.Background()
	if dir := os.Getenv(envHolder); dir != "" { // the other process
		b, err := buffer.Open(lockOptions(dir))
		if err == nil {
			err = b.Enqueue(ctx, []submit.Observation{obs(1), obs(2)})
		}
		if err != nil {
			t.Fatal(err)
		}
		_, _ = os.Stdout.WriteString("ready\n")
		time.Sleep(time.Minute)
		_ = b.Close()
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTwoProcesses$") //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), envHolder+"="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if _, err := io.ReadFull(out, make([]byte, len("ready\n"))); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir)
	start := time.Now()
	_, err = buffer.Open(lockOptions(dir))
	if !errors.Is(err, statedir.ErrLocked) || !strings.Contains(err.Error(), "in use by the collector service or another command") {
		t.Fatalf("the second process: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("it waited %s", d)
	}
	if !maps.EqualFunc(before, snapshot(t, dir), bytes.Equal) {
		t.Error("the second process changed the buffer")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	b, err := buffer.Open(lockOptions(dir))
	if err != nil || b.Depth() != 2 {
		t.Fatalf("after the first was killed: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestLockOfABuffer: the lock is made in a directory that has none, stays
// there, and is given back by Close and by an Open that fails.
func TestLockOfABuffer(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	lock := filepath.Join(dir, statedir.DataLock)
	b, err := buffer.Open(lockOptions(dir))
	if err == nil {
		err = errors.Join(b.Enqueue(ctx, []submit.Observation{obs(1)}), b.Close(), b.Close(), os.Remove(lock))
	}
	if err != nil {
		t.Fatal(err)
	}
	// Now it is the directory of a version that knew no lock.
	if b, err = buffer.Open(lockOptions(dir)); err != nil || b.Depth() != 1 {
		t.Fatalf("a directory without a lock: %v", err)
	}
	if _, err := buffer.Open(lockOptions(dir)); !errors.Is(err, statedir.ErrLocked) {
		t.Errorf("opened twice: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Errorf("after Close: %v", err)
	}
	old := filepath.Join(dir, "buffer.log")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.Open(lockOptions(dir)); err == nil || errors.Is(err, statedir.ErrLocked) {
		t.Fatalf("an old file: %v", err)
	}
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}
	if b, err = buffer.Open(lockOptions(dir)); err != nil {
		t.Fatalf("after an Open that failed: %v", err)
	}
	_ = b.Close()
}

// TestLockOfTheCaller: a caller that holds the lock elsewhere keeps it.
func TestLockOfTheCaller(t *testing.T) {
	state := t.TempDir()
	d, err := statedir.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	take := func() (*statedir.Lock, error) {
		return d.Lock(context.Background(), statedir.DataLock, statedir.Exclusive, 0)
	}
	l, err := take()
	if err != nil {
		t.Fatal(err)
	}
	o := lockOptions(filepath.Join(state, "buffer"))
	o.Lock = l
	b, err := buffer.Open(o)
	if err == nil {
		err = b.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(o.Dir, statedir.DataLock)); err == nil {
		t.Error("a second lock in the buffer's directory")
	}
	if _, err := take(); !errors.Is(err, statedir.ErrLocked) {
		t.Errorf("Close gave the caller's lock back: %v", err)
	}
	if err := l.Unlock(); err != nil {
		t.Fatal(err)
	}
}

type closing struct{ b *buffer.Buffer }

func (c closing) Submit(_ context.Context, obs []submit.Observation) (submit.Result, error) {
	return submit.Result{Accepted: len(obs)}, c.b.Close()
}

// TestNothingIsWrittenAfterClose: an answer that comes after Close must not
// touch files that another process may have by then.
func TestNothingIsWrittenAfterClose(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	b, err := buffer.Open(lockOptions(dir))
	if err == nil {
		err = b.Enqueue(ctx, []submit.Observation{obs(1)})
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "reserve")); err != nil { // a reason to write
		t.Fatal(err)
	}
	before := snapshot(t, dir)
	if _, err := b.Flush(ctx, closing{b}, 10); err == nil {
		t.Error("no error")
	}
	b.DiskLow()
	if b.Enqueue(ctx, []submit.Observation{obs(2)}) == nil || b.FinishRekey() == nil {
		t.Error("no error")
	}
	if !maps.EqualFunc(before, snapshot(t, dir), bytes.Equal) {
		t.Error("the directory changed")
	}
}
