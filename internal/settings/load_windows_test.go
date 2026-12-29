package settings_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

const text = "MEISCOPE_LOG_LEVEL=debug\r\n"

func TestMain(m *testing.M) {
	winsectest.Main(m, winsectest.Funcs{
		"load": func(a []string) (string, error) {
			get, err := settings.Load(a[0])
			if err != nil {
				return "", err
			}
			return get("MEISCOPE_LOG_LEVEL"), nil
		},
		"write": func(a []string) (string, error) { return "", os.WriteFile(a[0], []byte("x"), 0o600) },
	})
}

// installed makes the outer folder as the installation does, with the file.
func installed(t *testing.T) (base, outer, file string) {
	t.Helper()
	base = winsectest.Dir(t)
	outer = filepath.Join(base, "Meiscope Collector")
	if err := winsec.MakeDir(outer, winsec.ServiceReads); err != nil {
		t.Fatal(err)
	}
	root, err := winsec.OpenRoot(outer, winsec.ServiceReads)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	f, err := winsec.Create(root, settings.File, winsec.ServiceReads)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString(text)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	return base, outer, filepath.Join(outer, settings.File)
}

func TestLoad(t *testing.T) {
	base, outer, file := installed(t)
	get, err := settings.Load(outer)
	if err != nil || get("MEISCOPE_LOG_LEVEL") != "debug" {
		t.Fatalf("an administrator: %v", err)
	}
	r := winsectest.AsService(t, base, winsectest.Call{Do: "load", Args: []string{outer}}, winsectest.Call{Do: "write", Args: []string{file}})
	if r[0].Err != "" || r[0].Out != "debug" || r[1].Err == "" {
		t.Fatalf("the service reads and must not write: %+v", r)
	}

	release, err := winsectest.Hold(file, 0) // an editor that lets nobody read
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(500*time.Millisecond, release)
	if _, err := settings.Load(outer); err != nil {
		t.Errorf("while somebody has it open: %v", err)
	}

	if err := os.WriteFile(file, []byte("MEISCOPE_STATE_DIR='C:\\x'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.Load(outer); err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "MEISCOPE_STATE_DIR") {
		t.Errorf("a refused setting: %v", err)
	}

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if get, err := settings.Load(outer); err != nil || get("MEISCOPE_LOG_LEVEL") != "" {
		t.Errorf("without the file: %v", err)
	}
	if _, err := settings.Load(filepath.Join(base, "nothing")); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("without the folder: %v", err)
	}
}

func TestLoadRefuses(t *testing.T) {
	winsectest.GiveFilesAway(t)
	const (
		service = ";;;" + winsec.ServiceSID + ")"
		good    = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9" + service
	)
	replace := func(rights string) func(t *testing.T, base, outer, file string) {
		return func(t *testing.T, _, _, file string) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			winsectest.File(t, file, rights, text)
		}
	}
	for name, c := range map[string]struct {
		do func(t *testing.T, base, outer, file string)
		ok bool
	}{
		"as it must be":      {replace(good), true},
		"service may write":  {replace("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf" + service), false},
		"service owns it":    {replace(strings.Replace(good, "O:BA", "O:"+winsec.ServiceSID, 1)), false},
		"everybody may read": {replace(good + "(A;;0x1200a9;;;WD)"), false},
		"users may write":    {replace(good + "(A;;0x1301bf;;;BU)"), false},
		"a second name":      {func(t *testing.T, base, _, file string) { must(t, os.Link(file, filepath.Join(base, "second"))) }, false},
		"a link":             {func(t *testing.T, base, _, file string) { moveAndLink(t, file, filepath.Join(base, "target")) }, false},
		"a directory":        {func(t *testing.T, _, _, file string) { must(t, errors.Join(os.Remove(file), os.Mkdir(file, 0o700))) }, false},
		"users may write in the folder": {func(t *testing.T, _, outer, file string) {
			must(t, errors.Join(os.Remove(file), os.Remove(outer)))
			winsectest.Mkdir(t, outer, winsectest.Admin+"(A;OICI;0x1301bf;;;BU)")
			winsectest.File(t, file, good, text)
		}, false},
		"the folder is a junction": {func(t *testing.T, base, outer, _ string) { moveFolder(t, outer, filepath.Join(base, "moved")) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			base, outer, file := installed(t)
			c.do(t, base, outer, file)
			if _, err := settings.Load(outer); (err == nil) != c.ok {
				t.Fatalf("%v", err)
			}
		})
	}
}

// The advice in the refusal works: for a file that a person made elsewhere.
func TestTheAdviceForTheFile(t *testing.T) {
	winsectest.GiveFilesAway(t)
	_, outer, file := installed(t)
	must(t, os.Remove(file))
	winsectest.File(t, file, "O:BUG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)", text)
	_, err := settings.Load(outer)
	if err == nil {
		t.Fatal("a file of the users is accepted")
	}
	for _, args := range [][]string{{file, "/setowner", "*S-1-5-32-544"}, {file, "/reset"}} {
		if want := `icacls "` + file + `" ` + strings.Join(args[1:], " "); !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not say %s: %v", want, err)
		}
		if out, err := exec.CommandContext(t.Context(), "icacls", args...).CombinedOutput(); err != nil { //nolint:gosec // paths of the test
			t.Fatalf("icacls %v: %v %s", args, err, out)
		}
	}
	if get, err := settings.Load(outer); err != nil || get("MEISCOPE_LOG_LEVEL") != "debug" {
		t.Fatalf("after the advice: %v (%s)", err, winsectest.Rights(t, file))
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func moveAndLink(t *testing.T, file, to string) {
	t.Helper()
	must(t, errors.Join(os.Rename(file, to), os.Symlink(to, file)))
}

func moveFolder(t *testing.T, dir, to string) {
	t.Helper()
	must(t, os.Rename(dir, to))
	winsectest.Junction(t, dir, to)
}
