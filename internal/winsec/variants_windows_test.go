package winsec

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/windows"
)

const readWrite = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE

// TestVariants prints which ways of making a file Windows allows the service.
func TestVariants(t *testing.T) {
	dir := base(t)
	name := newName("variants")
	as(t, sidOf(name))
	state := filepath.Join(dir, "state")
	check(t, MakeDir(state, ServiceWrites))
	full := sddl(service, wanted(ServiceWrites, false, service))
	list := full[len("O:"+service):]
	noOwnerEntry := sddl(service, wanted(ServiceWrites, false, service)[:3])
	group := "O:" + service + "G:SY" + list
	const plus = readWrite | windows.DELETE
	var j job
	j.Service = service
	var what []string
	for _, v := range []struct {
		what, rights string
		access       uint32
	}{
		{"as Create does it", full, readWrite},
		{"with the right to delete", full, plus},
		{"with the group SYSTEM", group, readWrite},
		{"with both", group, plus},
		{"with its own group", "O:" + service + "G:" + service + list, readWrite},
		{"no rights given", "", readWrite},
		{"no rights given, right to delete", "", plus},
		{"only the list", list, readWrite},
		{"only the owner", "O:" + service, readWrite},
		{"list without protection", "O:" + service + "D:" + list[len("D:P"):], readWrite},
		{"no entry for the owner", noOwnerEntry, readWrite},
		{"no entry for the owner, right to delete", noOwnerEntry, plus},
		{"write only", full, windows.FILE_GENERIC_WRITE},
	} {
		what = append(what, v.what)
		j.Attempts = append(j.Attempts, attempt{Do: "variant " + strconv.Itoa(int(v.access)), Path: filepath.Join(state, strconv.Itoa(len(what))), To: v.rights})
	}
	for i, got := range asService(t, dir, name, j) {
		t.Logf("VARIANT %s: %q", what[i], got)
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
