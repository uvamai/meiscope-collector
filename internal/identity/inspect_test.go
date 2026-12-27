package identity_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// TestInspect: it says who the collector is, and hands out nothing that could
// be used to connect.
func TestInspect(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := identity.Inspect(dir); err == nil {
		t.Error("an identity without a directory")
	}
	s, err := identity.Save(dir, "https://core.example", key, cred)
	if err != nil {
		t.Fatal(err)
	}
	want := identity.Info{CollectorID: cred.CollectorID, CoreURL: "https://core.example", NotAfter: s.NotAfter()}
	if got, err := identity.Inspect(dir); err != nil || got != want {
		t.Errorf("%+v, %v, want %+v", got, err, want)
	}
	for f := range reflect.TypeFor[identity.Info]().Fields() {
		if k := f.Type.Kind(); k != reflect.String && f.Type != reflect.TypeFor[time.Time]() {
			t.Errorf("%s is a %v: only texts and times leave Inspect", f.Name, k)
		}
	}
	if err := os.Remove(filepath.Join(dir, "identity.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.Inspect(dir); err == nil || !strings.Contains(err.Error(), "not enrolled") {
		t.Errorf("without identity.pem: %v", err)
	}
}
