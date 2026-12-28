//go:build msi

package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
)

// TestInstalledProgram is about the program that the installer puts on a machine
// where nothing is installed yet.
func TestInstalledProgram(t *testing.T) {
	outer := filepath.Dir(identity.DefaultDir())
	if _, err := os.Lstat(outer); err == nil {
		t.Fatalf("%s is there: this test needs a machine without a collector", outer)
	}
	if p := buildPlatform(); p.OS != "windows" || p.Package != "msi" || !canEnrol(p) {
		t.Errorf("it calls itself %+v", p)
	}
	if !defaultEnrolDeps().refuseTokenArg {
		t.Error("it takes the code from the command line")
	}
	state := filepath.Join(t.TempDir(), "state")
	process := envOf(map[string]string{envStateDir: state, envScopeFile: filepath.Join(state, "scope.json")})
	for _, args := range [][]string{{"run"}, {"enrol", "--token-file", "-"}, {"ct-poll"}, {"credential", "init"}, {"privacy", "disable", "--yes"}, {"adapter", "list"}} {
		var out, errb bytes.Buffer
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second) // "run" would go on
		code := run(ctx, args, &out, &errb, process)
		cancel()
		if code != 1 || !strings.Contains(errb.String(), "not installed on this machine") || !strings.Contains(errb.String(), outer) {
			t.Errorf("%v: exit %d: %s", args, code, errb.String())
		}
	}
	for _, dir := range []string{outer, state} {
		if _, err := os.Lstat(dir); err == nil {
			t.Errorf("%s was made", dir)
		}
	}
	r, _ := http.NewRequest(http.MethodGet, "https://core.example", http.NoBody) //nolint:noctx // not sent
	if u, err := http.DefaultTransport.(*http.Transport).Proxy(r); err == nil {
		t.Errorf("Go's default transport works, with the proxy %v", u)
	}
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &out, &errb, process); code != 0 {
		t.Errorf("version: exit %d: %s", code, errb.String())
	}
}
