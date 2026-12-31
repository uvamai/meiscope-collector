package fsutil

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestReadFileCapped (C2): a plain file within the limit is read; a larger
// file, a link in its place and a directory are refused.
func TestReadFileCapped(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(ok, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadFileCapped(ok, 2); err != nil || string(b) != "{}" {
		t.Fatalf("plain file at the limit: %q, %v", b, err)
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), 1025), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileCapped(big, 1024); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("file over the limit: %v, want ErrTooLarge", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(ok, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	if b, err := ReadFileCapped(link, 1024); err == nil {
		t.Fatalf("a link was followed and read: %q", b)
	}
	if _, err := ReadFileCapped(dir, 1024); err == nil {
		t.Fatal("a directory was read")
	}
}
