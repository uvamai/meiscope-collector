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
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		_ = os.Remove(path)
	}
	path, link := filepath.Join(dir, "target.pem"), filepath.Join(dir, "link.pem")
	winsectest.File(t, path, strings.ReplaceAll(winsectest.Admin, "OICI", ""), testpki.PEM(ca.Cert))
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := egress.Transport(egress.Config{CABundle: link}, nil, egress.Options{}); err == nil {
		t.Error("a link to a good file is followed")
	}
}
