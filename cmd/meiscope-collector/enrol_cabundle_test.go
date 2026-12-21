package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/cabundle"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// runEnrolBuiltIn runs enrol with builtIn as the package's Meiscope CA
// bundle.
func runEnrolBuiltIn(t *testing.T, getenv func(string) string, builtIn string, args ...string) error {
	t.Helper()
	_, _, err := runEnrolBuiltInOut(t, getenv, builtIn, args...)
	return err
}

// runEnrolBuiltInOut is runEnrolBuiltIn that also returns what enrol printed.
func runEnrolBuiltInOut(t *testing.T, getenv func(string) string, builtIn string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errb bytes.Buffer
	deps := defaultEnrolDeps()
	deps.stdin = strings.NewReader("")
	deps.platform = func() enrol.Platform { return enroltest.Platform }
	deps.caBundle = func() []byte { return []byte(builtIn) }
	err = enrolCmd(context.Background(), args, &out, &errb, getenv, deps)
	return out.String(), errb.String(), err
}

// withEnv returns getenv with the keys in set replaced ("" unsets one).
func withEnv(getenv func(string) string, set map[string]string) func(string) string {
	return func(k string) string {
		if v, ok := set[k]; ok {
			return v
		}
		return getenv(k)
	}
}

// AC-G3-14 with the bundle shipped in the package: with no --ca-bundle and
// no MEISCOPE_CA_BUNDLE, enrol trusts the built-in bundle, and only it.
func TestEnrolTrustsTheBuiltInBundleByDefault(t *testing.T) {
	core := enroltest.NewCore(t)
	other := enroltest.NewCore(t)
	dir := t.TempDir()
	getenv := withEnv(enrolEnv(core, dir), map[string]string{"MEISCOPE_CA_BUNDLE": ""})

	// The built-in bundle is another CA: refused at the handshake, no code sent.
	if err := runEnrolBuiltIn(t, getenv, other.CAPEM(), "--token", "mse1_builtin"); err == nil {
		t.Fatal("enrolled against a core outside the built-in bundle")
	}
	if core.Requests("/collector/v1/enrol") != 0 {
		t.Fatal("the token reached a core outside the built-in bundle")
	}
	// No bundle anywhere: refused before any request, and the error says how
	// to give one.
	err := runEnrolBuiltIn(t, getenv, "", "--token", "mse1_builtin")
	if err == nil || !strings.Contains(err.Error(), "--ca-bundle") {
		t.Fatalf("no bundle: %v", err)
	}
	if core.Requests("/collector/v1/enrol") != 0 {
		t.Fatal("a request was sent without a bundle")
	}
	// The built-in bundle is the core's CA: enrolled.
	if err := runEnrolBuiltIn(t, getenv, core.CAPEM(), "--token", "mse1_builtin"); err != nil {
		t.Fatalf("built-in bundle: %v", err)
	}
}

// --ca-bundle wins over MEISCOPE_CA_BUNDLE and the built-in bundle, and it
// replaces the built-in bundle rather than adding to it.
func TestEnrolCABundleFlagOverrides(t *testing.T) {
	core := enroltest.NewCore(t)
	other := enroltest.NewCore(t)
	dir := t.TempDir()
	right := core.CAFile(t.TempDir())
	wrong := other.CAFile(t.TempDir())

	// The flag replaces a built-in bundle that would have worked.
	getenv := withEnv(enrolEnv(core, dir), map[string]string{"MEISCOPE_CA_BUNDLE": ""})
	if err := runEnrolBuiltIn(t, getenv, core.CAPEM(), "--ca-bundle", wrong, "--token", "mse1_flag"); err == nil {
		t.Fatal("--ca-bundle was added to the built-in bundle instead of replacing it")
	}
	// The flag wins over a wrong MEISCOPE_CA_BUNDLE and a wrong built-in bundle.
	getenv = withEnv(enrolEnv(core, dir), map[string]string{"MEISCOPE_CA_BUNDLE": wrong})
	if core.Requests("/collector/v1/enrol") != 0 {
		t.Fatal("a request reached the core before the right bundle was given")
	}
	if err := runEnrolBuiltIn(t, getenv, other.CAPEM(), "--ca-bundle", right, "--token", "mse1_flag"); err != nil {
		t.Fatalf("--ca-bundle: %v", err)
	}
}

// MEISCOPE_CA_BUNDLE, as set by installs before the bundle was built in,
// still works and wins over the built-in bundle.
func TestEnrolEnvBundleOverridesBuiltIn(t *testing.T) {
	core := enroltest.NewCore(t)
	other := enroltest.NewCore(t)
	dir := t.TempDir()
	if err := runEnrolBuiltIn(t, enrolEnv(core, dir), other.CAPEM(), "--token", "mse1_env"); err != nil {
		t.Fatalf("MEISCOPE_CA_BUNDLE: %v", err)
	}
}

// Sentinel Low-1: a bundle from a file gets the same check as the built-in
// one. A leaf certificate or any block other than a CA certificate (a
// private key above all) is refused before any request.
func TestEnrolChecksFileBundles(t *testing.T) {
	core := enroltest.NewCore(t)
	dir := t.TempDir()
	now := time.Now()
	leafCA := testpki.NewRoot(t, "leaf issuer", now)
	leaf, _ := leafCA.Issue(t, testpki.LeafTemplate("core.test", now, time.Hour, "core.test"))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}))
	for name, content := range map[string]string{
		"leaf":              testpki.PEM(leaf),
		"CA then leaf":      core.CAPEM() + testpki.PEM(leaf),
		"CA then a key":     core.CAPEM() + key,
		"CA then text":      core.CAPEM() + "hello\n",
		"no PEM at all":     "not a certificate\n",
		"empty file":        "",
		"key before the CA": key + core.CAPEM(),
	} {
		p := filepath.Join(t.TempDir(), "bundle.pem")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, via := range []string{"flag", "env"} {
			getenv := withEnv(enrolEnv(core, dir), map[string]string{"MEISCOPE_CA_BUNDLE": ""})
			args := []string{"--token", "mse1_check"}
			if via == "flag" {
				args = append([]string{"--ca-bundle", p}, args...)
			} else {
				getenv = withEnv(getenv, map[string]string{"MEISCOPE_CA_BUNDLE": p})
			}
			if err := runEnrolBuiltIn(t, getenv, core.CAPEM(), args...); err == nil {
				t.Errorf("%s via %s: accepted", name, via)
			}
		}
	}
	if n := core.Requests("/collector/v1/enrol"); n != 0 {
		t.Fatalf("%d requests reached the core with a refused bundle", n)
	}
}

// Sentinel Low-1/2: enrol says which bundle it trusts and its
// fingerprints; a MEISCOPE_CA_BUNDLE also gets a note to unset it.
func TestEnrolPrintsTrustSource(t *testing.T) {
	core := enroltest.NewCore(t)
	caSHA := cabundle.SHA256([]byte(core.CAPEM()))
	certSHA := cabundle.SHA256(core.CA.Cert.Raw)
	file := core.CAFile(t.TempDir())
	for _, tc := range []struct {
		name, env, flag, want string
		note                  bool
	}{
		{name: "built-in", want: "trusting the Meiscope CA bundle built into this package (sha256 " + caSHA + ")"},
		{name: "flag", flag: file, want: "trusting the CA bundle from --ca-bundle " + file + " (sha256 " + caSHA + ")"},
		{name: "env", env: file, want: "trusting the CA bundle from MEISCOPE_CA_BUNDLE " + file + " (sha256 " + caSHA + ")", note: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			getenv := withEnv(enrolEnv(core, dir), map[string]string{"MEISCOPE_CA_BUNDLE": tc.env})
			args := []string{"--token", "mse1_print_" + tc.name}
			if tc.flag != "" {
				args = append([]string{"--ca-bundle", tc.flag}, args...)
			}
			out, errOut, err := runEnrolBuiltInOut(t, getenv, core.CAPEM(), args...)
			if err != nil {
				t.Fatalf("%v (%s)", err, errOut)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("stdout %q lacks %q", out, tc.want)
			}
			if !strings.Contains(out, "certificate sha256 "+certSHA) {
				t.Fatalf("stdout %q lacks the certificate fingerprint", out)
			}
			if got := strings.Contains(errOut, "unset it"); got != tc.note {
				t.Fatalf("note shown %v, want %v: %q", got, tc.note, errOut)
			}
		})
	}
}
