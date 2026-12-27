package statedir

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	at := func(n ...string) string { return filepath.Join(append([]string{dir}, n...)...) }
	must(t, os.Mkdir(at("a"), 0o700), os.Mkdir(at("b"), 0o700), os.WriteFile(at("a", "x"), []byte("secret"), 0o600))
	if b, mode, err := ReadFile(at("a", "x"), 6); err != nil || string(b) != "secret" || !mode.IsRegular() {
		t.Errorf("%q, %v, %v", b, mode, err)
	}
	if b, _, err := ReadFile(at("a", "x"), 5); !errors.Is(err, ErrTooLarge) || b != nil || strings.Contains(err.Error(), "secre") {
		t.Errorf("over the limit: %q, %v", b, err)
	}
	if _, _, err := ReadFile(at("a", "none"), 5); !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), at("a", "none")) {
		t.Errorf("missing: %v", err)
	}
	if _, _, err := ReadFile(at("a"), 5); err == nil {
		t.Error("a directory was read")
	}
	t.Chdir(at("a"))
	if b, _, err := ReadFile("x", 6); err != nil || string(b) != "secret" {
		t.Errorf("relative: %q, %v", b, err)
	}
	if err := os.Symlink(at("a", "x"), at("b", "absolute")); err != nil {
		t.Skip("no links here: ", err)
	}
	must(t, os.Symlink(filepath.Join("..", "a", "x"), at("b", "relative")), os.Symlink("absolute", at("b", "twice")),
		os.Symlink("round", at("b", "round")), os.Symlink("nothing", at("b", "nowhere")))
	if runtime.GOOS == "windows" { // no link is followed there
		for _, n := range []string{"absolute", "relative", "twice", "round", "nowhere"} {
			if _, _, err := ReadFile(at("b", n), 6); !errors.Is(err, ErrRefused) {
				t.Errorf("%s: %v", n, err)
			}
		}
		return
	}
	for _, n := range []string{"absolute", "relative", "twice"} {
		if b, _, err := ReadFile(at("b", n), 6); err != nil || string(b) != "secret" {
			t.Errorf("%s: %q, %v", n, b, err)
		}
	}
	if _, _, err := ReadFile(at("b", "round"), 6); !errors.Is(err, ErrRefused) {
		t.Errorf("round: %v", err)
	}
	if _, _, err := ReadFile(at("b", "nowhere"), 6); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("nowhere: %v", err)
	}
}
