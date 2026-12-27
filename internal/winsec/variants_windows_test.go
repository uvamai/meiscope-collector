package winsec

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

const readWrite = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE

// TestVariants prints where Windows allows the service a file with rights of
// its own choice: it depends on the list of the directory.
func TestVariants(t *testing.T) {
	dir := base(t)
	name := newName("variants")
	as(t, sidOf(name))
	ours := wanted(ServiceWrites, true, service)
	with := func(mask uint32, n int) string {
		list := append([]entry(nil), ours[:n]...)
		list[2].mask = mask
		return sddl(administratorsSID, list)
	}
	const changeRights, takeOver = windows.WRITE_DAC, windows.WRITE_OWNER
	full := sddl(service, wanted(ServiceWrites, false, service))
	j := job{Service: service}
	var what []string
	for i, d := range []struct{ what, rights string }{
		{"our list", with(modify, 4)},
		{"our list without the entry for the owner", with(modify, 3)},
		{"service may change rights", with(modify|changeRights, 4)},
		{"service may take over", with(modify|takeOver, 4)},
		{"service may do both", with(modify|changeRights|takeOver, 4)},
		{"service has everything", with(fullAccess, 4)},
		{"service has everything, no entry for the owner", with(fullAccess, 3)},
		{"everybody has everything", loose},
	} {
		at := filepath.Join(dir, strconv.Itoa(i))
		mkdir(t, at, d.rights)
		for k, f := range []struct{ what, rights string }{
			{"owner and list", full},
			{"only the owner", "O:" + service},
			{"only the list", full[len("O:"+service):]},
			{"nothing", ""},
		} {
			what = append(what, d.what+" / "+f.what)
			j.Attempts = append(j.Attempts, attempt{Do: "variant " + strconv.Itoa(readWrite), Path: filepath.Join(at, strconv.Itoa(k)), To: f.rights})
		}
	}
	for i, got := range asService(t, dir, name, j) {
		if got == "" {
			got = "works"
		} else {
			got = got[strings.LastIndex(got, ": ")+2:]
		}
		t.Logf("VARIANT %s: %s", what[i], got)
	}
}

func variant(a attempt, access string) error {
	n, err := strconv.ParseUint(access, 10, 32)
	if err != nil {
		return err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if a.To != "" {
		if sd, err = windows.SecurityDescriptorFromString(a.To); err != nil {
			return err
		}
	}
	d, err := os.OpenRoot(filepath.Dir(a.Path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	f, err := openIn(d, filepath.Base(a.Path), uint32(n), windows.FILE_CREATE, sd)
	if err != nil {
		return err
	}
	return f.Close()
}
