package egress_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/testpki"
	"github.com/uvamai/meiscope-collector/internal/winsec/winsectest"
)

func TestBundleThatOthersCanChange(t *testing.T) {
	ca := testpki.NewRoot(t, "bundle CA", time.Now())
	dir := winsectest.Dir(t)
	for name, c := range map[string]struct {
		rights string
		ok     bool
	}{"admin": {winsectest.Admin, true}, "everybody": {winsectest.Loose, false}} {
		path := filepath.Join(dir, name+".pem")
		winsectest.File(t, path, strings.ReplaceAll(c.rights, "OICI", ""), testpki.PEM(ca.Cert))
		_, err := egress.Transport(egress.Config{CABundle: path}, nil, egress.Options{})
		if (err == nil) != c.ok || err != nil && !strings.Contains(err.Error(), "icacls") {
			t.Errorf("%s: %v", name, err)
		}
		_ = os.Remove(path)
	}
	path, link := filepath.Join(dir, "target.pem"), filepath.Join(dir, "link.pem")
	winsectest.File(t, path, strings.ReplaceAll(winsectest.Admin, "OICI", ""), testpki.PEM(ca.Cert))
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	// The rights of such a file are not what is wrong with it, and a command that
	// sets them would work on another machine or on the target of the link.
	for name, path := range map[string]string{"a link to a good file": link, "a share": `\\localhost\none\ca.pem`, "the good file through a share": `\\localhost\` + strings.Replace(path, ":", "$", 1)} {
		_, err := egress.Transport(egress.Config{CABundle: path}, nil, egress.Options{})
		if err == nil || strings.Contains(err.Error(), "icacls") || !strings.Contains(err.Error(), "a drive of this machine that only administrators") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
