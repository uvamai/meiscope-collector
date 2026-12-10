//go:build !windows

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
)

func writeToken(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // test file in t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A 0600 file owned by another user is refused before any request.
func TestEnrolRefusesTokenFileOwnedByAnotherUser(t *testing.T) {
	uid := os.Geteuid()
	if uid == 0 {
		t.Skip("running as root: a root-owned file is accepted by design")
	}
	core := enroltest.NewCore(t)
	dir := t.TempDir()
	getenv := enrolEnv(core, dir)
	tokPath := filepath.Join(dir, "token")
	writeToken(t, tokPath, "mse1_owner\n")

	// The file is owned by uid; pretend enrol runs as another, non-root user.
	geteuid = func() int { return uid + 1 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	before := core.Requests("/collector/v1/enrol")
	_, _, err := runEnrol(t, getenv, "", "--token-file", tokPath)
	if err == nil || !strings.Contains(err.Error(), "is owned by uid") {
		t.Fatalf("another user's file was accepted: %v", err)
	}
	if strings.Contains(err.Error(), "mse1_owner") {
		t.Fatal("error shows the token")
	}
	if core.Requests("/collector/v1/enrol") != before {
		t.Fatal("a request was sent")
	}
	if readFile(t, tokPath) != "mse1_owner\n" {
		t.Fatal("a refused file was changed")
	}

	// Positive control: the real owner enrols with the same file.
	geteuid = os.Geteuid
	if _, errOut, err := runEnrol(t, getenv, "", "--token-file", tokPath); err != nil {
		t.Fatalf("owner: %v (%s)", err, errOut)
	}
}

// A --token-file that is a symbolic link is refused, even to a good file.
func TestTokenFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	link := filepath.Join(dir, "link")
	writeToken(t, target, "mse1_link\n")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if tf, err := openTokenFile(link); err == nil {
		_ = tf.Close()
		t.Fatal("a symbolic link was accepted")
	}
}

func TestTokenFileWipeZeroesThenRemoves(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t")
	writeToken(t, p, "secret-code")
	tf, err := openTokenFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tf.Close() }()
	if tok, err := tf.read(); err != nil || tok != "secret-code" {
		t.Fatalf("read: %q %v", tok, err)
	}
	if err := tf.wipe(); err != nil {
		t.Fatal(err)
	}
	// The checked handle still reads the (now zeroed) inode.
	if _, err := tf.f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(tf.f)
	if len(b) != len("secret-code") || len(bytes.Trim(b, "\x00")) != 0 {
		t.Fatalf("content after wipe: %q", b)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
}

// After the checks and the read, the path is swapped (a symbolic link to a
// victim file, or another regular file renamed over it). The wipe must not
// zero or remove anything but the checked file.
func TestTokenFileWipeRefusesSwappedPath(t *testing.T) {
	for _, swap := range []string{"symlink", "rename"} {
		t.Run(swap, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "token")
			victim := filepath.Join(dir, "victim")
			writeToken(t, p, "mse1_swap\n")
			writeToken(t, victim, "precious")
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
			switch swap {
			case "symlink":
				if err := os.Symlink(victim, p); err != nil {
					t.Fatal(err)
				}
			case "rename":
				other := filepath.Join(dir, "other")
				writeToken(t, other, "attacker")
				if err := os.Rename(other, p); err != nil {
					t.Fatal(err)
				}
			}
			err = tf.wipe()
			if err == nil {
				t.Fatal("wiped a swapped path")
			}
			if swap == "rename" && !errors.Is(err, errTokenFileChanged) {
				t.Fatalf("rename: %v", err)
			}
			if readFile(t, victim) != "precious" {
				t.Fatal("the symlink target was changed")
			}
			if _, err := os.Lstat(p); err != nil {
				t.Fatalf("the swapped path was removed: %v", err)
			}
			if swap == "rename" && readFile(t, p) != "attacker" {
				t.Fatal("the swapped-in file was changed")
			}
		})
	}
}
