package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// TestOwnEntriesNamesOnlyWhatIsInTheStateDirectory: a path given by a
// setting or a flag adds the entry of the state directory it leads through,
// and nothing when it leads elsewhere.
func TestOwnEntriesNamesOnlyWhatIsInTheStateDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	const buf = "MEISCOPE_BUFFER_DIR"
	type test struct {
		cwd   string // default base
		dir   string // default dir
		env   map[string]string
		paths []string
		want  []string // besides the default names
	}
	cases := map[string]test{
		"nothing set":                   {},
		"empty and blank settings":      {cwd: sub, env: map[string]string{buf: " "}, paths: []string{""}},
		"the directory itself":          {env: map[string]string{buf: dir}},
		"next to it":                    {env: map[string]string{buf: filepath.Join(base, "other", "project")}, paths: []string{dir + "-2/x"}},
		"above it":                      {env: map[string]string{buf: base}},
		"deep in it":                    {env: map[string]string{buf: filepath.Join(dir, "spool", "push")}, want: []string{"spool"}},
		"in it by way of another":       {env: map[string]string{buf: dir + "/../state/x"}, want: []string{"x"}},
		"blanks around it":              {env: map[string]string{buf: " " + filepath.Join(dir, "x") + "\n"}, want: []string{"x"}},
		"a name that starts with dots":  {env: map[string]string{buf: filepath.Join(dir, "..x")}, want: []string{"..x"}},
		"a relative setting":            {env: map[string]string{buf: "state/x"}, want: []string{"x"}},
		"a relative state directory":    {dir: "state", env: map[string]string{buf: filepath.Join(dir, "x")}, want: []string{"x"}},
		"flags":                         {paths: []string{filepath.Join(dir, "ca"), filepath.Join(dir, "token")}, want: []string{"ca", "token"}},
		"the token from standard input": {paths: []string{"-"}},
	}
	for _, v := range []string{
		"MEISCOPE_SCOPE_STATE_FILE", "MEISCOPE_SCOPE_FILE", "MEISCOPE_CT_STATE_FILE", buf, "MEISCOPE_ADAPTER_STATE_FILE",
		"MEISCOPE_RECEIVER_DIR", "MEISCOPE_CREDENTIAL_FILE", "MEISCOPE_CREDENTIAL_KEY_FILE", "MEISCOPE_CA_BUNDLE",
	} {
		cases[v] = test{env: map[string]string{v: filepath.Join(dir, "x")}, want: []string{"x"}}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if c.cwd == "" {
				c.cwd = base
			}
			if c.dir == "" {
				c.dir = dir
			}
			t.Chdir(c.cwd)
			got := ownEntries(envOf(c.env), c.dir, c.paths...)
			want := append([]string{"scope-versions.json", "ct-state.json", "vault.json", "credentials.age", "credentials-key.txt", "privacy.lock", "data.lock", "identity.lock", "credentials.lock", "adapters.lock", "renewal.reserve", "main", "main.held", "unreadable", "reserve"}, c.want...)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// TestCABundleIsReadWithALimit: enrol runs as root and reads the bundle under
// the rules for such files.
func TestCABundleIsReadWithALimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := errors.Join(os.WriteFile(p, nil, 0o600), os.Truncate(p, statedir.MaxFile+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := enrolTrust(p, "", nil); !errors.Is(err, statedir.ErrTooLarge) || !strings.Contains(err.Error(), "--ca-bundle") {
		t.Error(err)
	}
}
