// Package scripts_test runs the package maintainer scripts against a stub
// systemctl, for every argument dpkg and rpm pass them.
//
// The scripts name absolute paths (/run/systemd/system, the state directory,
// /etc/meiscope-collector). The test runs a copy of each script in which
// those paths are moved under a temporary root; nothing else in the copy is
// changed, and the shipped scripts have no test hook. A copy that still
// names an absolute path outside that root is refused, so a path added to a
// script later cannot make the test act on the real system.
package scripts_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const unit = "meiscope-collector.service"

// stub is the systemctl the scripts find on PATH. It records its arguments
// in $STUB_LOG, fails for the verbs listed in $STUB_FAIL and, for is-active,
// prints $STUB_STATE and exits with $STUB_RC.
const stub = `#!/bin/sh
echo "$*" >>"$STUB_LOG"
case " $STUB_FAIL " in
*" $1 "*)
	echo "stub systemctl: $1 failed" >&2
	exit 1
	;;
esac
if [ "$1" = is-active ]; then
	if [ -n "$STUB_STATE" ]; then echo "$STUB_STATE"; fi
	exit "${STUB_RC:-0}"
fi
exit 0
`

// absPath finds an absolute path in a script line.
var absPath = regexp.MustCompile(`(?:^|[\s"'=(])(/[A-Za-z][^\s"';)]*)`)

// host is a temporary root standing in for the machine the package is on.
type host struct {
	t    *testing.T
	sh   string
	root string // forward slashes, as written into the script copies
	bin  string // holds the stub systemctl
}

func newHost(t *testing.T, systemd bool) *host {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	h := &host{t: t, sh: sh, root: filepath.ToSlash(t.TempDir()), bin: t.TempDir()}
	if err := os.WriteFile(filepath.Join(h.bin, "systemctl"), []byte(stub), 0o700); err != nil { //nolint:gosec // the stub must be executable
		t.Fatal(err)
	}
	h.mkdir("/var/lib/private")
	h.mkdir("/etc")
	if systemd {
		h.mkdir("/run/systemd/system")
	}
	return h
}

// path is where the absolute path p of the real machine is under the root.
func (h *host) path(p string) string { return filepath.FromSlash(h.root + p) }

func (h *host) mkdir(p string) {
	h.t.Helper()
	if err := os.MkdirAll(h.path(p), 0o700); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) exists(p string) bool {
	h.t.Helper()
	_, err := os.Lstat(h.path(p))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		h.t.Fatal(err)
	}
	return err == nil
}

// script copies the named script with its absolute paths moved under root.
func (h *host) script(name string) string {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Clean(name))
	if err != nil {
		h.t.Fatal(err)
	}
	moved := strings.NewReplacer(
		"/run/systemd/system", h.root+"/run/systemd/system",
		"/var/lib/", h.root+"/var/lib/",
		"/etc/meiscope-collector", h.root+"/etc/meiscope-collector",
	).Replace(string(raw))
	if name != "postremove.sh" && moved == string(raw) {
		h.t.Fatalf("%s: no path was moved under the test root", name)
	}
	for _, line := range strings.Split(moved, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range absPath.FindAllStringSubmatch(line, -1) {
			if m[1] != "/dev/null" && !strings.HasPrefix(m[1], h.root) {
				h.t.Fatalf("%s names %s, which the test does not move under its root: %q", name, m[1], line)
			}
		}
	}
	out := filepath.Join(h.t.TempDir(), name)
	if err := os.WriteFile(out, []byte(moved), 0o600); err != nil { //nolint:gosec // out is under the test's own temporary directory
		h.t.Fatal(err)
	}
	return out
}

// result is what one run of a script did.
type result struct {
	code   int
	calls  []string // systemctl invocations, in order
	stderr string
}

// run runs the script with args. env adds STUB_* settings for the stub.
func (h *host) run(name string, env []string, args ...string) result {
	h.t.Helper()
	log := filepath.Join(h.t.TempDir(), "systemctl.log")
	cmd := exec.Command(h.sh, append([]string{h.script(name)}, args...)...) //nolint:gosec // sh on a copy of the repo's own script
	cmd.Env = append(os.Environ(),
		"PATH="+h.bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+filepath.ToSlash(log))
	cmd.Env = append(cmd.Env, env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var r result
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		r.code = exit.ExitCode()
	case err != nil:
		h.t.Fatal(err)
	}
	r.stderr = stderr.String()
	b, err := os.ReadFile(filepath.Clean(log))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		h.t.Fatal(err)
	}
	if s := strings.TrimSpace(string(b)); s != "" {
		r.calls = strings.Split(s, "\n")
	}
	return r
}

// want checks the exit code and the systemctl calls of r.
func want(t *testing.T, r result, code int, calls ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("exit code %d, want %d (stderr: %q)", r.code, code, r.stderr)
	}
	if !slices.Equal(r.calls, calls) {
		t.Errorf("systemctl calls %q, want %q", r.calls, calls)
	}
}

// silent checks that a run that made no systemctl call also said nothing.
func silent(t *testing.T, r result) {
	t.Helper()
	if r.stderr != "" {
		t.Errorf("stderr %q, want none", r.stderr)
	}
}

var (
	stop     = "disable --now " + unit
	isActive = "is-active " + unit
	reload   = "daemon-reload"
	restart  = "try-restart " + unit
)

// disableFailed is what preremove.sh says when "systemctl disable --now" fails.
const disableFailed = `meiscope-collector: "systemctl disable --now ` + unit + `" failed: the unit may still be enabled and start at the next boot; check with: systemctl is-enabled ` + unit + "\n"

// TestPreremove: removing the package (deb remove, rpm 0) stops and disables
// the service, and is refused, loudly, when the service is still running
// afterwards. An upgrade stops nothing.
func TestPreremove(t *testing.T) {
	const name = "preremove.sh"
	for _, arg := range []string{"remove", "0"} {
		t.Run(arg+"/stopped", func(t *testing.T) {
			r := newHost(t, true).run(name, []string{"STUB_STATE=inactive", "STUB_RC=3"}, arg)
			want(t, r, 0, stop, isActive)
			silent(t, r)
		})
		// Every state in which the collector may still be running refuses the
		// removal: never exit 0 with the service left running.
		for _, state := range []string{"active", "activating", "reloading", "refreshing", "deactivating"} {
			t.Run(arg+"/"+state, func(t *testing.T) {
				rc := "STUB_RC=3"
				if state == "active" || state == "reloading" || state == "refreshing" {
					rc = "STUB_RC=0"
				}
				r := newHost(t, true).run(name, []string{"STUB_STATE=" + state, rc}, arg)
				want(t, r, 1, stop, isActive)
				if !strings.Contains(r.stderr, "the service is still running and could not be stopped") ||
					!strings.Contains(r.stderr, "systemctl stop meiscope-collector") {
					t.Errorf("stderr %q does not say the service is still running and how to stop it", r.stderr)
				}
			})
		}
		// The same when the stop itself failed.
		t.Run(arg+"/stop fails, still active", func(t *testing.T) {
			r := newHost(t, true).run(name, []string{"STUB_FAIL=disable", "STUB_STATE=active"}, arg)
			want(t, r, 1, stop, isActive)
			if !strings.Contains(r.stderr, "still running") {
				t.Errorf("stderr %q does not say the service is still running", r.stderr)
			}
			if !strings.Contains(r.stderr, disableFailed) {
				t.Errorf("stderr %q does not name the unit that may still be enabled", r.stderr)
			}
		})
		t.Run(arg+"/stop fails, not running", func(t *testing.T) {
			r := newHost(t, true).run(name, []string{"STUB_FAIL=disable", "STUB_STATE=inactive", "STUB_RC=3"}, arg)
			want(t, r, 0, stop, isActive)
			if !strings.Contains(r.stderr, "disable failed") {
				t.Errorf("stderr %q: the failed stop must not pass in silence", r.stderr)
			}
			// The script's own line: it names the unit and says that it may
			// still be enabled (N-4); the exit code stays 0, nothing is running.
			if !strings.Contains(r.stderr, disableFailed) || strings.Contains(r.stderr, "still running") {
				t.Errorf("stderr %q: want the line about the unit that may still be enabled, and no claim that it is running", r.stderr)
			}
		})
		for _, state := range []string{"failed", "unknown"} {
			t.Run(arg+"/"+state, func(t *testing.T) {
				r := newHost(t, true).run(name, []string{"STUB_STATE=" + state, "STUB_RC=3"}, arg)
				want(t, r, 0, stop, isActive)
			})
		}
		// In a chroot or offline mode is-active prints nothing and exits 0:
		// that is not "still running" (Sentinel F-2 on collector #39).
		t.Run(arg+"/chroot", func(t *testing.T) {
			r := newHost(t, true).run(name, []string{"STUB_STATE=", "STUB_RC=0"}, arg)
			want(t, r, 0, stop, isActive)
			silent(t, r)
		})
		t.Run(arg+"/no systemd", func(t *testing.T) {
			r := newHost(t, false).run(name, nil, arg)
			want(t, r, 0)
			silent(t, r)
		})
	}
	for _, arg := range []string{"upgrade", "deconfigure", "failed-upgrade", "1", "2"} {
		for _, systemd := range []bool{true, false} {
			t.Run(arg, func(t *testing.T) {
				r := newHost(t, systemd).run(name, []string{"STUB_STATE=active"}, arg)
				want(t, r, 0)
				silent(t, r)
			})
		}
	}
}

// TestPostinstall: a first install starts nothing, an upgrade restarts a
// running collector, and a systemd that cannot be reached never fails the
// install (Sentinel F-3 on collector #39).
func TestPostinstall(t *testing.T) {
	const name = "postinstall.sh"
	for _, c := range []struct {
		title string
		args  []string
		calls []string
	}{
		{"configure, first install", []string{"configure"}, []string{reload}},
		{"configure, empty old version", []string{"configure", ""}, []string{reload}},
		{"configure, upgrade", []string{"configure", "0.3.0"}, []string{reload, restart}},
		{"abort-upgrade", []string{"abort-upgrade", "0.5.0"}, []string{reload}},
		{"abort-remove", []string{"abort-remove"}, []string{reload}},
		{"abort-deconfigure", []string{"abort-deconfigure"}, []string{reload}},
		{"rpm 0", []string{"0"}, []string{reload}},
		{"rpm 1, first install", []string{"1"}, []string{reload}},
		{"rpm 2, upgrade", []string{"2"}, []string{reload, restart}},
	} {
		t.Run(c.title, func(t *testing.T) {
			r := newHost(t, true).run(name, nil, c.args...)
			want(t, r, 0, c.calls...)
			silent(t, r)
		})
		t.Run(c.title+"/systemd out of reach", func(t *testing.T) {
			r := newHost(t, true).run(name, []string{"STUB_FAIL=daemon-reload try-restart"}, c.args...)
			want(t, r, 0, c.calls...)
			if !strings.Contains(r.stderr, "meiscope-collector: systemd could not be reached (daemon-reload failed); run: systemctl daemon-reload") {
				t.Errorf("stderr %q does not report the failed daemon-reload", r.stderr)
			}
			if restarts := slices.Contains(c.calls, restart); restarts != strings.Contains(r.stderr, "could not restart the service; run: systemctl restart meiscope-collector") {
				t.Errorf("stderr %q: restart attempted %v, and the failed restart must be reported exactly then", r.stderr, restarts)
			}
		})
		t.Run(c.title+"/no systemd", func(t *testing.T) {
			r := newHost(t, false).run(name, nil, c.args...)
			want(t, r, 0)
			silent(t, r)
		})
	}
}

// TestPostremove: remove reloads systemd and says the identity is still
// there; a deb purge deletes it; an upgrade does nothing.
func TestPostremove(t *testing.T) {
	const name = "postremove.sh"
	const state, link, etc = "/var/lib/private/meiscope-collector", "/var/lib/meiscope-collector", "/etc/meiscope-collector"
	// install lays out what a packaged, enrolled collector leaves behind. The
	// link is a symbolic link where the platform lets the test make one.
	install := func(t *testing.T, h *host) (symlink bool) {
		t.Helper()
		h.mkdir(state)
		h.mkdir(etc)
		if err := os.WriteFile(h.path(state+"/identity.pem"), []byte("key"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("private", "meiscope-collector"), h.path(link)); err != nil {
			t.Logf("no symbolic link here (%v): the link path is left out", err)
			return false
		}
		return true
	}
	for _, arg := range []string{"remove", "0"} {
		for _, fail := range []string{"", "STUB_FAIL=daemon-reload"} {
			t.Run(arg+"/"+fail, func(t *testing.T) {
				h := newHost(t, true)
				install(t, h)
				r := h.run(name, []string{fail}, arg)
				want(t, r, 0, reload)
				if !h.exists(state + "/identity.pem") {
					t.Error("remove deleted the identity; only a purge may")
				}
				for _, s := range []string{"identity (private key) is still in", "revoke or retire the collector in the Meiscope portal"} {
					if !strings.Contains(r.stderr, s) {
						t.Errorf("stderr %q does not say %q", r.stderr, s)
					}
				}
			})
		}
		t.Run(arg+"/nothing left", func(t *testing.T) {
			r := newHost(t, true).run(name, nil, arg)
			want(t, r, 0, reload)
			silent(t, r)
		})
		t.Run(arg+"/no systemd", func(t *testing.T) {
			r := newHost(t, false).run(name, nil, arg)
			want(t, r, 0)
			silent(t, r)
		})
	}
	for _, systemd := range []bool{true, false} {
		t.Run("purge", func(t *testing.T) {
			h := newHost(t, systemd)
			symlink := install(t, h)
			calls := []string{reload}
			if !systemd {
				calls = nil
			}
			want(t, h.run(name, nil, "purge"), 0, calls...)
			if h.exists(state) {
				t.Error("purge left the state directory (the private key)")
			}
			if symlink && h.exists(link) {
				t.Error("purge left the state directory link")
			}
			if h.exists(etc) {
				t.Error("purge left the empty /etc/meiscope-collector")
			}
			if !h.exists("/var/lib/private") || !h.exists("/etc") {
				t.Error("purge deleted a parent directory")
			}
		})
	}
	// A link that points somewhere else is removed; what it points at is not.
	t.Run("purge/link elsewhere", func(t *testing.T) {
		h := newHost(t, true)
		h.mkdir("/srv/other")
		if err := os.WriteFile(h.path("/srv/other/keep"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(h.path("/srv/other"), h.path(link)); err != nil {
			t.Skipf("no symbolic link here: %v", err)
		}
		want(t, h.run(name, nil, "purge"), 0, reload)
		if h.exists(link) {
			t.Error("purge left the link")
		}
		if !h.exists("/srv/other/keep") {
			t.Error("purge deleted the content of the directory the link pointed at")
		}
	})
	// A configuration directory that still holds a file is kept.
	t.Run("purge/etc not empty", func(t *testing.T) {
		h := newHost(t, true)
		h.mkdir(etc)
		if err := os.WriteFile(h.path(etc+"/core-ca.pem"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		want(t, h.run(name, []string{"STUB_FAIL=daemon-reload"}, "purge"), 0, reload)
		if !h.exists(etc + "/core-ca.pem") {
			t.Error("purge deleted a file the operator put in /etc/meiscope-collector")
		}
	})
	for _, arg := range []string{"upgrade", "failed-upgrade", "abort-install", "abort-upgrade", "disappear", "1", "2"} {
		for _, systemd := range []bool{true, false} {
			t.Run(arg, func(t *testing.T) {
				h := newHost(t, systemd)
				install(t, h)
				r := h.run(name, nil, arg)
				want(t, r, 0)
				silent(t, r)
				if !h.exists(state + "/identity.pem") {
					t.Errorf("%s deleted the identity", arg)
				}
			})
		}
	}
}
