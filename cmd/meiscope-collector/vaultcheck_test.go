package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/vault"
)

// Tests of credential check, credential list and the credentials part of
// /status (design section 9). Each test says its steps and expected result.

// checkVault is a vault for credential check.
type checkFake struct {
	mapReader
	signIn error
	caps   []string // on every path asked about; nil: the rights check is refused
	// paths overrides caps for one path; a random path of the check
	// (meiscope-check-...) is denied unless probe is set.
	paths  map[string][]string
	probe  []string
	asked  []string
	closed bool
}

func (c *checkFake) SignIn(context.Context) error { return c.signIn }

func (c *checkFake) LastSignIn() vault.SignInInfo {
	return vault.SignInInfo{Issuer: "Test CA", TokenTTL: 5 * time.Minute}
}

func (c *checkFake) ReadVersion(ctx context.Context, name string, e vault.Entry) (credential.Secret, int, error) {
	v, err := c.Read(ctx, name, e)
	return v, 4, err
}

func (c *checkFake) Capabilities(_ context.Context, paths []string) (map[string][]string, error) {
	if c.caps == nil {
		return nil, errors.New("HTTP 403")
	}
	c.asked = append(c.asked[:0], paths...)
	out := map[string][]string{}
	for _, p := range paths {
		switch v, ok := c.paths[p]; {
		case ok:
			out[p] = v
		case strings.Contains(p, "/meiscope-check-"):
			out[p] = []string{"deny"}
			if c.probe != nil {
				out[p] = c.probe
			}
		default:
			out[p] = c.caps
		}
	}
	return out, nil
}

func (c *checkFake) Close() { c.closed = true }

func installedCheckHost(t *testing.T, f *checkFake) *vaultHost {
	t.Helper()
	h := newVaultHost(t, f)
	h.ok("vault", "use", h.setup, "--remove-file-values")
	return h
}

// Steps: a vault where every name works; credential check, then with --json.
// Expected: the first line names the vault, the issuer, the sign-in and the
// token's lifetime; each name "works" with mount, path, field and version;
// no value is shown; the token is revoked (reader closed); exit code 0.
func TestCheckAllWork(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}}
	h := installedCheckHost(t, f)
	out := h.ok("check")
	want := "vault https://vault.example.com:8200: certificate ok (issuer: Test CA), sign-in ok, token valid 5m0s\n" +
		"api_token            works   secret/meiscope/api, field token, version 4\n" +
		"certspotter_api_key  works   secret/meiscope/ct, field key, version 4\n"
	if out != want {
		t.Fatalf("check:\n%s\nwant:\n%s", out, want)
	}
	if !f.closed {
		t.Fatal("the reader was not closed")
	}
	out = h.ok("check", "--json")
	var res checkResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Vault.SignIn != "ok" || res.Rights != "ok" || len(res.Names) != 2 || res.Names[0].Result != "works" || res.Names[0].Version != 4 || res.Vault.TokenTTL != 300 {
		t.Fatalf("json %+v", res)
	}
}

// Steps: one name refused by the vault; one name asked for by name.
// Expected: FAILED with the reason and where, exit code not 0; only the
// named one is read when a name is given.
func TestCheckOneFails(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}}
	h := installedCheckHost(t, f)
	f.mapReader = mapReader{"api_token": "new-value"}
	out, err := h.run("check")
	if !errors.Is(err, errCheckFailed) || !strings.Contains(out, "certspotter_api_key  FAILED  refused (secret/meiscope/ct, field key)") {
		t.Fatalf("check: %v\n%s", err, out)
	}
	out = h.ok("check", "api_token")
	if strings.Contains(out, "certspotter") {
		t.Fatalf("named check read more: %s", out)
	}
	h.wantErr("not in the vault setup", "check", "local_token")
}

// Steps: the sign-in fails. Expected: the first line says so with the reason,
// every name is FAILED "no sign-in", exit code not 0.
func TestCheckSignInFails(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}}
	h := installedCheckHost(t, f)
	f.signIn = errors.New("vault vault.example.com:8200: sign-in refused")
	out, err := h.run("check")
	if !errors.Is(err, errCheckFailed) || !strings.Contains(out, "vault https://vault.example.com:8200: sign-in FAILED: vault vault.example.com:8200: sign-in refused\n") ||
		strings.Count(out, "FAILED  no sign-in") != 2 {
		t.Fatalf("check: %v\n%s", err, out)
	}
}

// Steps: the token may also update; the rights check is refused.
// Expected: a warning that names the credential and the right; "rights not
// checked". Neither alone fails the check.
func TestCheckRights(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read", "update"}}
	h := installedCheckHost(t, f)
	out := h.ok("check")
	if !strings.Contains(out, "WARNING: the sign-in may do more than read: api_token: update, certspotter_api_key: update.") {
		t.Fatalf("check:\n%s", out)
	}
	f.caps = nil
	if out := h.ok("check"); !strings.Contains(out, "rights not checked (sys/capabilities-self): HTTP 403") {
		t.Fatalf("check:\n%s", out)
	}
	out = h.ok("check", "--json")
	var res checkResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Rights != "not_checked" || res.RightsError != "HTTP 403" {
		t.Fatalf("json %+v %v", res, err)
	}
}

// Steps (S1): the listed kv 2 path is denied, its kv 1 form can be read.
// Expected: the name fails with "kv looks wrong" and the kv to set; with
// both forms denied there is no such hint.
func TestCheckKVLooksWrong(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"deny"}}
	h := installedCheckHost(t, f)
	f.mapReader = mapReader{"certspotter_api_key": "k"} // api_token refused
	f.paths = map[string][]string{"secret/data/meiscope/ct": {"read"}, "secret/meiscope/api": {"read"}}
	out, err := h.run("check")
	if !errors.Is(err, errCheckFailed) || !strings.Contains(out, "api_token            FAILED  refused; kv looks wrong: the path can be read as kv 1 (") {
		t.Fatalf("check: %v\n%s", err, out)
	}
	delete(f.paths, "secret/meiscope/api")
	if out, _ := h.run("check"); strings.Contains(out, "kv looks wrong") {
		t.Fatalf("hint without a readable other form:\n%s", out)
	}
}

// Steps (S2): the policy also reads a random path of the mount that is not
// listed; then it does not. Expected: a warning that names the mount and
// rights "reads_unlisted"; none after. The random path is asked about in the
// same request as the listed ones, and differs between two checks.
func TestCheckReadsUnlisted(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}, probe: []string{"read"}}
	h := installedCheckHost(t, f)
	out := h.ok("check")
	if !strings.Contains(out, "WARNING: the sign-in may read secrets that are not listed, in mount secret.") {
		t.Fatalf("check:\n%s", out)
	}
	first := slices.IndexFunc(f.asked, func(p string) bool { return strings.HasPrefix(p, "secret/data/meiscope-check-") })
	if first < 0 || !slices.Contains(f.asked, "secret/data/meiscope/api") {
		t.Fatalf("asked %v", f.asked)
	}
	probe := f.asked[first]
	var res checkResult
	if err := json.Unmarshal([]byte(h.ok("check", "--json")), &res); err != nil || res.Rights != "reads_unlisted" || !slices.Equal(res.Unlisted, []string{"secret"}) {
		t.Fatalf("json %+v %v", res, err)
	}
	if slices.Contains(f.asked, probe) {
		t.Fatal("the same random path twice")
	}
	f.probe = nil
	if out := h.ok("check"); strings.Contains(out, "not listed") {
		t.Fatalf("check:\n%s", out)
	}
}

// Steps: every listed path is denied. Expected: rights "cannot_read" and a
// warning, never "ok".
func TestCheckNothingReadable(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"deny"}}
	h := installedCheckHost(t, f)
	out, _ := h.run("check", "--json")
	var res checkResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Rights != "cannot_read" {
		t.Fatalf("json %+v %v", res, err)
	}
	if out := h.ok("check"); !strings.Contains(out, "WARNING: the sign-in may read none of the listed secrets") {
		t.Fatalf("check:\n%s", out)
	}
}

// Steps: flags between and after names: "check a b --json", "check a --json b".
// Expected: JSON, and only the named credentials; --json is never taken for a
// name.
func TestCheckFlagsAfterNames(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}}
	h := installedCheckHost(t, f)
	for _, args := range [][]string{{"check", "api_token", "certspotter_api_key", "--json"}, {"check", "api_token", "--json", "certspotter_api_key"}, {"check", "api_token", "--json"}} {
		var res checkResult
		if err := json.Unmarshal([]byte(h.ok(args...)), &res); err != nil {
			t.Fatalf("%v: not JSON: %v", args, err)
		}
		if len(res.Names) != len(args)-2 {
			t.Fatalf("%v: %d names", args, len(res.Names))
		}
	}
}

// Steps: a listed name also gets a value in the credential file (written
// behind the command's back). Expected: check marks it FAILED (in both, so
// not used), fails, and shows neither value.
func TestCheckNameInBoth(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}}
	h := installedCheckHost(t, f)
	// An older version or an editor writes the name into the file: the file
	// itself refuses it, so the test writes the encrypted file directly.
	key, err := os.ReadFile(h.file.IdentityPath)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(key))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := os.ReadFile(h.file.Path)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := age.Decrypt(bytes.NewReader(enc), ids...)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	if err := json.NewDecoder(dec).Decode(&m); err != nil {
		t.Fatal(err)
	}
	m["api_token"] = "file-value"
	plain, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out2 bytes.Buffer
	w, err := age.Encrypt(&out2, ids[0].(*age.X25519Identity).Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Write(plain)
	if err := errors.Join(err, w.Close(), os.WriteFile(h.file.Path, out2.Bytes(), 0o600)); err != nil {
		t.Fatal(err)
	}
	out, err := h.run("check")
	if !errors.Is(err, errCheckFailed) || !strings.Contains(out, "api_token            FAILED  ") ||
		strings.Contains(out, "file-value") || strings.Contains(out, "new-value") {
		t.Fatalf("check: %v\n%s", err, out)
	}
}

// Steps: the sign-in limit says wait. Expected: check fails, says when the
// next try is allowed, and no name is read.
func TestCheckObeysSignInLimit(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}}
	h := installedCheckHost(t, f)
	f.signIn = fmt.Errorf("vault vault.example.com:8200: next sign-in allowed at 09:20: %w", vault.ErrSignInWait)
	out, err := h.run("check")
	if !errors.Is(err, errCheckFailed) || !strings.Contains(out, "next sign-in allowed at 09:20") || strings.Contains(out, "works") {
		t.Fatalf("check: %v\n%s", err, out)
	}
}

// Steps: results with a failed sign-in and no names, with one failed name,
// and with all working. Expected: only the last ends with 0.
func TestCheckExitCode(t *testing.T) {
	works := checkVault{SignIn: "ok"}
	for _, c := range []struct {
		res  checkResult
		want bool
	}{
		{checkResult{Vault: checkVault{SignIn: "failed"}}, false},
		{checkResult{Vault: works, Names: []checkName{{Result: "works"}, {Result: "failed"}}}, false},
		{checkResult{Vault: works, Names: []checkName{{Result: "works"}}}, true},
	} {
		if got := c.res.allWork(); got != c.want {
			t.Errorf("%+v: %v", c.res, got)
		}
	}
}

// Steps: credential check without a vault setup. Expected: says so, fails.
func TestCheckWithoutSetup(t *testing.T) {
	h := newVaultHost(t, &checkFake{mapReader: fullVault})
	h.wantErr("no vault setup is installed", "check")
}

// statusFake is a reader's view for /status.
type statusFake struct {
	st     map[string]vault.NameStatus
	memory bool
}

func (s statusFake) Status() (map[string]vault.NameStatus, bool) { return s.st, s.memory }

// Steps: two readers of one vault saw names; one counts in memory.
// Expected: /status shows the vault's origin (no path), each listed name with
// source vault, the newest success and error, an error class only while the
// last thing was an error, and signin_count memory; JSON without any value.
func TestStatusOfVaultNames(t *testing.T) {
	var r readers
	if r.status() != nil {
		t.Fatal("status without a vault")
	}
	t0 := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	r.track("https://vault.example.com:8200", []string{"api_token", "ct_key", "never_read"}, statusFake{st: map[string]vault.NameStatus{
		"api_token": {LastSuccess: t0, LastError: t0.Add(time.Minute), ErrorClass: "tls"},
		"ct_key":    {LastError: t0, ErrorClass: "refused"},
	}})
	r.track("https://vault.example.com:8200", []string{"api_token"}, statusFake{memory: true, st: map[string]vault.NameStatus{
		"api_token": {LastSuccess: t0.Add(2 * time.Minute)},
	}})
	st := r.status()
	if st.Vault != "https://vault.example.com:8200" || st.SignInCount != "memory" {
		t.Fatalf("%+v", st)
	}
	if a := st.Names["api_token"]; a.Source != "vault" || !a.LastSuccess.Equal(t0.Add(2*time.Minute)) || a.ErrorClass != "" {
		t.Fatalf("api_token %+v", a)
	}
	if c := st.Names["ct_key"]; c.ErrorClass != "refused" || !c.LastSuccess.IsZero() {
		t.Fatalf("ct_key %+v", c)
	}
	b, err := json.Marshal(st)
	if err != nil || !strings.Contains(string(b), `"signin_count":"memory"`) || !strings.Contains(string(b), `"never_read":{"source":"vault"}`) {
		t.Fatalf("json %s %v", b, err)
	}
}

// Steps: an Azure Key Vault setup; credential check, then with --json.
// Expected: the vault's address is https://NAME.vault.azure.net; rights are
// not checked, with the role to give, and the rights call is never made;
// each name works with the name of its secret and no mount or path.
func TestCheckAzure(t *testing.T) {
	f := &checkFake{mapReader: fullVault, caps: []string{"read"}}
	h := newVaultHost(t, f)
	h.write(`{"version":1,"azure":{"vault":"kv-meiscope","auth":"managed_identity"},"credentials":{"api_token":{"secret":"api-token"},"certspotter_api_key":{"secret":"ct-key"}}}`)
	h.ok("vault", "use", h.setup, "--remove-file-values")
	out, err := h.run("check")
	for _, want := range []string{
		"vault https://kv-meiscope.vault.azure.net: certificate ok (issuer: Test CA), sign-in ok",
		"rights not checked: " + vault.ErrNoRights.Error() + "\n",
		"api_token            works   secret api-token", // the fake gives version 4
		"certspotter_api_key  works   secret ct-key",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("check lacks %q:\n%s", want, out)
		}
	}
	if err != nil || f.asked != nil || strings.Contains(out, "capabilities") {
		t.Errorf("%v, asked %v", err, f.asked)
	}
	var res checkResult
	if err := json.Unmarshal([]byte(h.ok("check", "--json")), &res); err != nil {
		t.Fatal(err)
	}
	if res.Rights != "not_checked" || res.Vault.Address != "https://kv-meiscope.vault.azure.net" || res.Names[0].Secret != "api-token" || res.Names[0].Mount != "" {
		t.Errorf("json %+v", res)
	}
}
