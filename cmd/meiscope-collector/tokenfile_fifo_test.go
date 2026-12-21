//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// within runs fn and fails the test if it has not returned after d: a FIFO
// opened without O_NONBLOCK would block forever (F11, collector #28
// Sentinel Low-4).
func within(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("still blocked after %s: a FIFO open waited for its other end", d)
		return nil
	}
}

// A FIFO given as --token-file is refused at once, not waited on.
func TestTokenFileRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "token")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	err := within(t, 5*time.Second, func() error {
		tf, err := openTokenFile(p)
		if err == nil {
			_ = tf.Close()
		}
		return err
	})
	if err == nil {
		t.Fatal("a FIFO was accepted as the token file")
	}
}

// After the read, the path is swapped for a FIFO with no reader. The wipe
// must fail at once (ENXIO) instead of hanging enrol, and leave the FIFO.
func TestTokenFileWipeDoesNotBlockOnSwappedFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "token")
	writeToken(t, p, "mse1_fifo\n")
	tf, err := openTokenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tf.Close() }()
	if _, err := tf.read(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := within(t, 5*time.Second, tf.wipe); err == nil {
		t.Fatal("wiped a swapped-in FIFO")
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("the FIFO was removed: %v", err)
	}
	if fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("path mode %v, want the FIFO left in place", fi.Mode())
	}
}
