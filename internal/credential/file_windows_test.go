package credential

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

// The credential file and its key in the state directory of the installed
// service: an administrator sets them up, the service only reads them.

func storeIn(dir string) FileSource {
	return FileSource{Path: filepath.Join(dir, "credentials.age"), IdentityPath: filepath.Join(dir, "credentials-key.txt")}
}

func winStore(t *testing.T) (f FileSource, state, base string) {
	t.Helper()
	base = winsectest.Dir(t)
	outer := filepath.Join(base, "outer")
	state = filepath.Join(outer, "state")
	if err := errors.Join(winsec.MakeDir(outer, winsec.ServiceReads), winsec.MakeDir(state, winsec.ServiceWrites)); err != nil {
		t.Fatal(err)
	}
	return storeIn(state), state, base
}

func TestMain(m *testing.M) {
	winsectest.Main(m, winsectest.Funcs{
		"get": func(a []string) (string, error) {
			s, err := storeIn(a[0]).Get(context.Background(), "api_token")
			return s.Reveal(), err
		},
		"init": func(a []string) (string, error) { return "", InitIdentity(storeIn(a[0]).IdentityPath) },
		"set":  func(a []string) (string, error) { return "", storeIn(a[0]).Set("api_token", "of the service") },
		"make": func(a []string) (string, error) { // the content in base64: arguments are text, the credential file is not
			b, err := base64.StdEncoding.DecodeString(a[1])
			if err != nil {
				return "", err
			}
			return "", os.WriteFile(a[0], b, 0o600)
		},
		"write": func(a []string) (string, error) {
			f, err := os.OpenFile(a[0], os.O_WRONLY, 0)
			if err != nil {
				return "", err
			}
			return "", f.Close()
		},
		"remove": func(a []string) (string, error) { return "", os.Remove(a[0]) },
		"rename": func(a []string) (string, error) { return "", os.Rename(a[0], a[1]) },
		"hold": func(a []string) (string, error) {
			release, err := winsectest.Hold(a[0], 0)
			if err != nil {
				return "", err
			}
			defer release()
			if err := os.WriteFile(a[1], nil, 0o600); err != nil {
				return "", err
			}
			time.Sleep(15 * time.Second)
			return "", nil
		},
	})
}

// strict says why the service could change the file, or somebody else use it.
func strict(state, name string) error {
	root, err := winsec.OpenRoot(state, winsec.ServiceWrites)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := winsec.Open(root, name, winsec.ServiceReads)
	if err != nil {
		return err
	}
	return f.Close()
}

// TestTheServiceReadsAndCannotChange: neither the values nor the key, and it
// cannot bring an older file back.
func TestTheServiceReadsAndCannotChange(t *testing.T) {
	f, state, base := winStore(t)
	if err := errors.Join(InitIdentity(f.IdentityPath), f.Set("api_token", "old")); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Set("api_token", "new"); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(state, "mine")
	calls := []winsectest.Call{{Do: "get", Args: []string{state}}, {Do: "make", Args: []string{mine, base64.StdEncoding.EncodeToString(old)}}}
	want := []winsectest.Result{{Out: "new"}, {}}
	for _, p := range []string{f.Path, f.IdentityPath} {
		calls = append(calls,
			winsectest.Call{Do: "write", Args: []string{p}}, winsectest.Call{Do: "remove", Args: []string{p}},
			winsectest.Call{Do: "rename", Args: []string{p, p + "-moved"}}, winsectest.Call{Do: "rename", Args: []string{mine, p}})
		for range 4 {
			want = append(want, winsectest.Result{Err: "denied"})
		}
	}
	calls = append(calls, winsectest.Call{Do: "get", Args: []string{state}})
	want = append(want, winsectest.Result{Out: "new"})
	for i, got := range winsectest.AsService(t, base, calls...) {
		if w := want[i]; got.Out != w.Out || w.Err == "" && got.Err != "" || !strings.Contains(got.Err, w.Err) {
			t.Errorf("%s: %+v, want %+v", calls[i].Do, got, w)
		}
	}
	for _, p := range []string{f.Path, f.IdentityPath} {
		if err := strict(state, filepath.Base(p)); err != nil {
			t.Errorf("%v (%s)", err, winsectest.Rights(t, p))
		}
	}
}

// TestTheTemporaryFileIsStrictToo: it has the content before the rename.
func TestTheTemporaryFileIsStrictToo(t *testing.T) {
	f, state, _ := winStore(t)
	d, name, err := openBeside(f.Path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	tmp, at, err := d.CreateTemp(".", "."+name+"-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tmp.Close(), strict(state, at)); err != nil {
		t.Error(err)
	}
}

// TestFilesThatTheServiceMadeFirst: the service may add files to the
// directory, so it can take these names before an administrator does.
func TestFilesThatTheServiceMadeFirst(t *testing.T) {
	good := newStore(t)
	if err := good.Set("api_token", "of the service"); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(good.IdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	values, err := os.ReadFile(good.Path)
	if err != nil {
		t.Fatal(err)
	}
	same := func(path string, want []byte) {
		t.Helper()
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, want) { //nolint:gosec // a path of the test
			t.Errorf("%s is not as the service made it: %d bytes, want %d (%v)", path, len(b), len(want), err)
		}
	}
	refused := func(what string, err error) { // because of the owner, not the content
		t.Helper()
		if !errors.Is(err, statedir.ErrRefused) || !strings.Contains(err.Error(), "its owner is "+winsec.ServiceSID) || strings.Contains(err.Error(), string(key)) {
			t.Errorf("%s: %v", what, err)
		}
	}
	t.Run("key", func(t *testing.T) {
		f, state, base := winStore(t)
		if r := winsectest.AsService(t, base, winsectest.Call{Do: "make", Args: []string{f.IdentityPath, base64.StdEncoding.EncodeToString(key)}}); r[0].Err != "" {
			t.Fatal(r[0].Err)
		}
		same(f.IdentityPath, key)
		if err := InitIdentity(f.IdentityPath); err == nil {
			t.Error("made over the file of the service")
		}
		refused("set", f.Set("api_token", "of the admin"))
		same(f.IdentityPath, key)
		if got := names(t, state); strings.Contains(got, "credentials.age") {
			t.Errorf("a value was written: %s", got)
		}
	})
	t.Run("values", func(t *testing.T) {
		f, _, base := winStore(t)
		if err := InitIdentity(f.IdentityPath); err != nil {
			t.Fatal(err)
		}
		if r := winsectest.AsService(t, base, winsectest.Call{Do: "make", Args: []string{f.Path, base64.StdEncoding.EncodeToString(values)}}); r[0].Err != "" {
			t.Fatal(r[0].Err)
		}
		same(f.Path, values)
		refused("set", f.Set("other_token", "of the admin"))
		_, err := f.Get(t.Context(), "api_token")
		refused("get", err)
		same(f.Path, values)
	})
	t.Run("made by the service itself", func(t *testing.T) {
		_, state, base := winStore(t)
		for _, r := range winsectest.AsService(t, base, winsectest.Call{Do: "init", Args: []string{state}}, winsectest.Call{Do: "set", Args: []string{state}}) {
			if r.Err == "" {
				t.Error("the service set up credentials")
			}
		}
	})
}

// TestSetWhileTheServiceHoldsTheFile: it ends, and the old values stay.
func TestSetWhileTheServiceHoldsTheFile(t *testing.T) {
	f, state, base := winStore(t)
	if err := errors.Join(InitIdentity(f.IdentityPath), f.Set("api_token", "old")); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(state, "ready")
	wait := winsectest.Start(t, base, winsectest.Call{Do: "hold", Args: []string{f.Path, ready}})
	for range 400 {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	err := f.Set("api_token", "new")
	took := time.Since(start)
	if err == nil || took > 10*time.Second {
		t.Errorf("after %s: %v", took, err)
	}
	if r := wait(); r[0].Err != "" {
		t.Fatal(r[0].Err)
	}
	if s, err := f.Get(t.Context(), "api_token"); err != nil || s.Reveal() != "old" {
		t.Errorf("the old value: %v", err)
	}
	if got := names(t, state); strings.Contains(got, ".credentials.age-") {
		t.Errorf("left behind: %s", got)
	}
	if err := f.Set("api_token", "new"); err != nil {
		t.Errorf("afterwards: %v", err)
	}
}

// TestOpenKeyAndValues: others could read or change the file. No value is
// used, and none is shown.
func TestOpenKeyAndValues(t *testing.T) {
	const ours = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	for name, rights := range map[string]string{
		"everybody": winsectest.Loose, "users read": ours + "(A;;FR;;;BU)", "the service writes": ours + "(A;;0x1301bf;;;" + winsec.ServiceSID + ")",
		"a person": ours + "(A;;FR;;;S-1-5-21-1-2-3-1001)", "no list": "O:BAG:SYD:NO_ACCESS_CONTROL",
	} {
		for _, which := range []string{"credentials.age", "credentials-key.txt"} {
			t.Run(name+" "+which, func(t *testing.T) {
				f, state, _ := winStore(t)
				if err := errors.Join(InitIdentity(f.IdentityPath), f.Set("api_token", "value")); err != nil {
					t.Fatal(err)
				}
				at := filepath.Join(state, which)
				b, err := os.ReadFile(at) //nolint:gosec // a path of the test
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(at); err != nil {
					t.Fatal(err)
				}
				winsectest.File(t, at, rights, string(b))
				_, getErr := f.Get(t.Context(), "api_token")
				for what, err := range map[string]error{"get": getErr, "set": f.Set("other_token", "x")} {
					if !errors.Is(err, statedir.ErrRefused) || strings.Contains(err.Error(), "AGE-SECRET-KEY") {
						t.Errorf("%s: %v", what, err)
					}
				}
			})
		}
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, e := range entries {
		s = append(s, e.Name())
	}
	return strings.Join(s, " ")
}
