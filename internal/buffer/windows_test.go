//go:build windows

package buffer

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

// The buffer of the installed service, in the state directory that an
// administrator made.

// inBuffer runs do with the buffer in the directory that is the first argument
// and returns how many observations wait then.
func inBuffer(do func(b *Buffer) error) func([]string) (string, error) {
	return func(a []string) (string, error) {
		b, err := Open(Options{Dir: a[0], Policy: privacy.Full(), OwnKeys: true})
		if err != nil {
			return "", err
		}
		err = do(b)
		n := strconv.Itoa(b.Depth())
		return n, errors.Join(err, b.Close())
	}
}

var serviceDoes = winsectest.Funcs{
	"open": inBuffer(func(*Buffer) error { return nil }),
	"add":  inBuffer(func(b *Buffer) error { return b.Enqueue(ctx, numbered(0, 3)) }),
	"rekey": inBuffer(func(b *Buffer) error {
		return errors.Join(b.Enqueue(ctx, numbered(3, 1)), b.Rekey())
	}),
	"deliver": inBuffer(func(b *Buffer) error {
		_, err := b.Flush(ctx, &core{calls: 9}, 0)
		return err
	}),
}

func TestMain(m *testing.M) { winsectest.Main(m, serviceDoes) }

func call(do, dir string) winsectest.Call { return winsectest.Call{Do: do, Args: []string{dir}} }

func serviceBuffer(t *testing.T) (base, dir string) {
	t.Helper()
	base = winsectest.Dir(t)
	outer := filepath.Join(base, "outer")
	state := filepath.Join(outer, "state")
	if err := errors.Join(winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites)); err != nil {
		t.Fatal(err)
	}
	return base, filepath.Join(state, "buffer")
}

func want(t *testing.T, got []winsectest.Result, depth ...string) {
	t.Helper()
	for i, r := range got {
		if r.Err != "" || r.Out != depth[i] {
			t.Fatalf("call %d: %q, want %q: %s", i, r.Out, depth[i], r.Err)
		}
	}
}

// TestTheServiceKeepsItsOwnKeys: the service makes the directory, the keys and
// the segments, changes the key and delivers. Nobody else has any right there.
func TestTheServiceKeepsItsOwnKeys(t *testing.T) {
	base, dir := serviceBuffer(t)
	want(t, winsectest.AsService(t, base, call("add", dir), call("open", dir), call("rekey", dir), call("open", dir)), "3", "3", "4", "4")
	if _, err := os.Stat(filepath.Join(dir, "key-1")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old key: %v", err)
	}
	segment, err := filepath.Glob(filepath.Join(dir, mainStream, "*"+segmentSuffix))
	if err != nil || len(segment) == 0 {
		t.Fatalf("%v, %v", segment, err)
	}
	for _, path := range append(segment, filepath.Join(dir, "key-2")) {
		root, err := winsec.OpenRoot(filepath.Dir(path), winsec.ServiceWrites)
		if err != nil {
			t.Fatal(err)
		}
		f, err := winsec.Open(root, filepath.Base(path), winsec.ServiceWrites)
		if err != nil {
			t.Errorf("%s: %v", path, err)
		} else {
			_ = f.Close()
		}
		_ = root.Close()
	}
	want(t, winsectest.AsService(t, base, call("deliver", dir), call("open", dir)), "0", "0")
}

// TestKeyFilesThatAreRefused: a key that others could read or have made is not
// used, and nothing in the buffer is changed.
func TestKeyFilesThatAreRefused(t *testing.T) {
	const (
		list   = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;" + winsec.ServiceSID + ")"
		person = "S-1-5-21-1-2-3-1001"
	)
	base, dir := serviceBuffer(t)
	want(t, winsectest.AsService(t, base, call("add", dir)), "3")
	key := filepath.Join(dir, "key-1")
	raw, err := os.ReadFile(key) //nolint:gosec // a path of the test
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, rights, why string }{
		{"everybody may read", "O:BAG:SY" + list + "(A;;FR;;;WD)", "S-1-1-0"},
		{"a person may read", "O:BAG:SY" + list + "(A;;FR;;;" + person + ")", person},
		{"a person owns it", "O:" + person + "G:SY" + list, "its owner is " + person},
		{"good", "O:BAG:SY" + list, ""},
	} {
		if err := os.Remove(key); err != nil {
			t.Fatal(err)
		}
		winsectest.File(t, key, c.rights, string(raw))
		before := names(t, dir)
		r := winsectest.AsService(t, base, call("open", dir))[0]
		if c.why == "" {
			want(t, []winsectest.Result{r}, "3")
			continue
		}
		if !strings.Contains(r.Err, key) || !strings.Contains(r.Err, c.why) {
			t.Errorf("%s: %q", c.what, r.Err)
		}
		if after := names(t, dir); after != before {
			t.Errorf("%s: %s, before %s", c.what, after, before)
		}
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	all := ""
	err := filepath.WalkDir(dir, func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := e.Info()
		if err == nil && !fi.IsDir() {
			all += fmt.Sprintf("%s %d; ", path, fi.Size())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all
}
