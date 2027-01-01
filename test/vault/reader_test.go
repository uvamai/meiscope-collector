//go:build vaultreal

package vaultreal

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/vault"
)

// Each test below says its steps and its expected result; the case numbers
// are those of the table in design section 12. README.md lists them too.

// fixture is what one test sets up on the server: two KV mounts, an AppRole
// mount and a read-only policy, all with a random prefix.
type fixture struct {
	s    *server
	ns   string
	p    string // prefix
	kv1  string
	kv2  string
	auth string
}

// role is one AppRole: one per collector, never shared.
type role struct {
	name, id string
	mu       sync.Mutex
	secret   string
	accessor string
	mark     string
}

func (r *role) secretID() string { r.mu.Lock(); defer r.mu.Unlock(); return r.secret }

func setup(t *testing.T, s *server, ns string) *fixture {
	t.Helper()
	p := "vt" + randomHex(3) + "-"
	f := &fixture{s: s, ns: ns, p: p, kv1: p + "kv1", kv2: p + "kv2", auth: p + "approle"}
	s.call(t, s.addr, ns, http.MethodPost, "sys/mounts/"+f.kv1, map[string]any{"type": "kv", "options": map[string]string{"version": "1"}}, nil)
	s.call(t, s.addr, ns, http.MethodPost, "sys/mounts/"+f.kv2, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
	s.call(t, s.addr, ns, http.MethodPost, "sys/auth/"+f.auth, map[string]any{"type": "approle"}, nil)
	policy := fmt.Sprintf("path %q { capabilities = [\"read\"] }\npath %q { capabilities = [\"read\"] }\n",
		f.kv1+"/meiscope/*", f.kv2+"/data/meiscope/*")
	s.call(t, s.addr, ns, http.MethodPut, "sys/policies/acl/"+p+"read", map[string]string{"policy": policy}, nil)
	t.Cleanup(func() {
		// Remove what the test made (the container goes anyway; an external
		// server keeps nothing of ours). Errors are only logged.
		for _, path := range []string{"sys/mounts/" + f.kv1, "sys/mounts/" + f.kv2, "sys/auth/" + f.auth, "sys/policies/acl/" + p + "read"} {
			if _, err := s.try(s.addr, ns, http.MethodDelete, path, nil, nil); err != nil {
				t.Logf("clean up: %v", err)
			}
		}
	})
	f.put(t, f.kv1, 1, "meiscope/api", "token", "kv1-"+randomHex(8))
	f.put(t, f.kv2, 2, "meiscope/api", "token", "kv2-"+randomHex(8))
	f.put(t, f.kv2, 2, "other/api", "token", "other-"+randomHex(8))
	return f
}

// put writes one field.
func (f *fixture) put(t *testing.T, mount string, kv int, path, field, value string) {
	t.Helper()
	if kv == 2 {
		// A new KV 2 mount refuses writes for a moment while it upgrades.
		var err error
		for range 20 {
			if _, err = f.s.try(f.s.addr, f.ns, http.MethodPost, mount+"/data/"+path, map[string]any{"data": map[string]string{field: value}}, nil); err == nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatal(err)
	}
	f.s.call(t, f.s.addr, f.ns, http.MethodPost, mount+"/"+path, map[string]string{field: value}, nil)
}

// newRole makes a role with the settings of design section 3 and one secret id.
func (f *fixture) newRole(t *testing.T, extra map[string]any) *role {
	t.Helper()
	r := &role{name: f.p + "role" + randomHex(2), mark: randomHex(16)}
	body := map[string]any{
		"token_policies": []string{f.p + "read"}, "token_ttl": "5m", "token_max_ttl": "5m", "token_type": "service",
		"secret_id_num_uses": 0, "token_num_uses": 0, "secret_id_ttl": "24h",
	}
	for k, v := range extra {
		body[k] = v
	}
	f.s.call(t, f.s.addr, f.ns, http.MethodPost, "auth/"+f.auth+"/role/"+r.name, body, nil)
	var id struct {
		Data struct {
			RoleID string `json:"role_id"`
		} `json:"data"`
	}
	f.s.call(t, f.s.addr, f.ns, http.MethodGet, "auth/"+f.auth+"/role/"+r.name+"/role-id", nil, &id)
	r.id = id.Data.RoleID
	f.newSecretID(t, r)
	return r
}

// newSecretID gives the role a new secret id; the old one stays valid.
func (f *fixture) newSecretID(t *testing.T, r *role) {
	t.Helper()
	var sid struct {
		Data struct {
			SecretID string `json:"secret_id"`
			Accessor string `json:"secret_id_accessor"`
		} `json:"data"`
	}
	f.s.call(t, f.s.addr, f.ns, http.MethodPost, "auth/"+f.auth+"/role/"+r.name+"/secret-id", map[string]any{}, &sid)
	r.mu.Lock()
	r.secret, r.accessor = sid.Data.SecretID, sid.Data.Accessor
	r.mu.Unlock()
}

// destroySecretID destroys the role's current secret id.
func (f *fixture) destroySecretID(t *testing.T, r *role) {
	t.Helper()
	r.mu.Lock()
	acc := r.accessor
	r.mu.Unlock()
	f.s.call(t, f.s.addr, f.ns, http.MethodPost, "auth/"+f.auth+"/role/"+r.name+"/secret-id-accessor/destroy", map[string]string{"secret_id_accessor": acc}, nil)
}

// reader makes the collector's reader for role r with the count file in dir.
func (f *fixture) reader(t *testing.T, r *role, dir string, change func(*vault.Config, *vault.Options)) (*vault.HashiCorpReader, error) {
	t.Helper()
	c := &vault.Config{Version: 1, HashiCorp: &vault.HashiCorp{
		Connection: vault.Connection{CAPEM: f.s.caPEM, Proxy: vault.ProxyDirect},
		Address:    f.s.addr, Namespace: f.ns, AuthMount: f.auth, RoleID: r.id,
	}}
	o := vault.Options{
		StateDir: dir, Service: true, NoPause: true,
		Own: func(_ context.Context, ref string) (credential.Secret, error) {
			switch ref {
			case credential.RefVaultSecretID:
				return credential.NewSecret(r.secretID()), nil
			case credential.RefSignInMarkKey:
				return credential.NewSecret(r.mark), nil
			}
			return credential.Secret{}, credential.ErrNotFound
		},
		Note: func(s string) { t.Logf("note: %s", s) },
	}
	if change != nil {
		change(c, &o)
	}
	rd, err := vault.NewHashiCorp(c, o)
	if err == nil {
		t.Cleanup(rd.Close)
	}
	return rd, err
}

func (f *fixture) mustReader(t *testing.T, r *role, change func(*vault.Config, *vault.Options)) *vault.HashiCorpReader {
	t.Helper()
	rd, err := f.reader(t, r, t.TempDir(), change)
	if err != nil {
		t.Fatal(err)
	}
	return rd
}

func (f *fixture) entry(kv int, path string) vault.Entry {
	m := f.kv1
	if kv == 2 {
		m = f.kv2
	}
	return vault.Entry{Mount: m, KV: kv, Path: path, Field: "token"}
}

// value reads a field as the admin, to compare.
func (f *fixture) value(t *testing.T, kv int, path string) string {
	t.Helper()
	var a struct {
		Data map[string]any `json:"data"`
	}
	if kv == 2 {
		f.s.call(t, f.s.addr, f.ns, http.MethodGet, f.kv2+"/data/"+path, nil, &a)
		inner, _ := a.Data["data"].(map[string]any)
		v, _ := inner["token"].(string)
		return v
	}
	f.s.call(t, f.s.addr, f.ns, http.MethodGet, f.kv1+"/"+path, nil, &a)
	v, _ := a.Data["token"].(string)
	return v
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return c
}

// tokenLike matches the tokens of Vault (hvs.) and OpenBao (s.).
var tokenLike = regexp.MustCompile(`\b(hvs|s)\.[A-Za-z0-9]{20,}`)

// noSecret fails when err shows a secret id, role id or token.
func noSecret(t *testing.T, err error, r *role) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{r.secretID(), r.id} {
		if s != "" && strings.Contains(err.Error(), s) {
			t.Fatalf("error shows a secret: %v", err)
		}
	}
	if tokenLike.MatchString(err.Error()) {
		t.Fatalf("error may show a token: %v", err)
	}
}

// Case 1. Steps: read a KV 1 and a KV 2 field; write a new value; read
// again; ask for the KV 2 version. Expected: the values the admin wrote; the
// new value at the next read (nothing kept); version 1 then 2; the token
// lives 5 minutes; the issuer of the certificate is shown.
func TestKVOneAndTwo(t *testing.T) {
	f := setup(t, start(t), "")
	r := f.newRole(t, nil)
	rd := f.mustReader(t, r, nil)
	for _, kv := range []int{1, 2} {
		got, err := rd.Read(ctx(t), "api_token", f.entry(kv, "meiscope/api"))
		if err != nil || got.Reveal() != f.value(t, kv, "meiscope/api") {
			t.Fatalf("kv %d: %v", kv, err)
		}
	}
	_, v, err := rd.ReadVersion(ctx(t), "api_token", f.entry(2, "meiscope/api"))
	if err != nil || v != 1 {
		t.Fatalf("version %d, %v", v, err)
	}
	f.put(t, f.kv2, 2, "meiscope/api", "token", "new-"+randomHex(8))
	got, v, err := rd.ReadVersion(ctx(t), "api_token", f.entry(2, "meiscope/api"))
	if err != nil || v != 2 || got.Reveal() != f.value(t, 2, "meiscope/api") {
		t.Fatalf("after a change: version %d, %v", v, err)
	}
	info := rd.LastSignIn()
	if info.TokenTTL != 5*time.Minute || info.Issuer == "" {
		t.Fatalf("sign-in info %+v", info)
	}
	if f.s.openBao && info.Issuer != "Meiscope Test Vault CA" {
		t.Fatalf("issuer %q", info.Issuer)
	}
}

// Case 1, namespace (OpenBao only; Vault namespaces need Enterprise). Steps:
// a namespace with its own mounts and role. Expected: the read works with the
// namespace set in the setup.
func TestNamespace(t *testing.T) {
	s := start(t)
	if !s.openBao {
		t.Skip("namespaces need OpenBao or Vault Enterprise: NOT VERIFIED on this server")
	}
	ns := "meiscope" + randomHex(2)
	s.call(t, s.addr, "", http.MethodPost, "sys/namespaces/"+ns, map[string]any{}, nil)
	f := setup(t, s, ns)
	r := f.newRole(t, nil)
	rd := f.mustReader(t, r, nil)
	got, err := rd.Read(ctx(t), "api_token", f.entry(2, "meiscope/api"))
	if err != nil || got.Reveal() != f.value(t, 2, "meiscope/api") {
		t.Fatalf("namespace read: %v", err)
	}
}

// Case 2. Steps: a path outside the policy; the newest KV 2 version deleted;
// a KV 2 entry read as KV 1 and the other way round; the rights call.
// Expected: refused (403), not-found (404), an error for each wrong kv, and
// no value, token or id in any error; rights: read on the listed path, deny
// on the other.
func TestRefusalsAndRights(t *testing.T) {
	f := setup(t, start(t), "")
	r := f.newRole(t, nil)
	rd := f.mustReader(t, r, nil)
	_, err := rd.Read(ctx(t), "other", f.entry(2, "other/api"))
	if vault.ErrorClass(err) != "refused" {
		t.Fatalf("outside the policy: %q %v", vault.ErrorClass(err), err)
	}
	noSecret(t, err, r)
	f.put(t, f.kv2, 2, "meiscope/gone", "token", "x")
	f.s.call(t, f.s.addr, f.ns, http.MethodPost, f.kv2+"/delete/meiscope/gone", map[string]any{"versions": []int{1}}, nil)
	_, err = rd.Read(ctx(t), "gone", f.entry(2, "meiscope/gone"))
	if vault.ErrorClass(err) != "not-found" || errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("deleted version: %q %v", vault.ErrorClass(err), err)
	}
	for _, e := range []vault.Entry{
		{Mount: f.kv2, KV: 1, Path: "meiscope/api", Field: "token"},
		{Mount: f.kv1, KV: 2, Path: "meiscope/api", Field: "token"},
	} {
		if _, err := rd.Read(ctx(t), "wrong_kv", e); err == nil {
			t.Fatalf("wrong kv %+v read", e)
		} else {
			t.Logf("wrong kv %d on %s: %s: %v", e.KV, e.Mount, vault.ErrorClass(err), err)
			noSecret(t, err, r)
		}
	}
	ok, other := f.kv2+"/data/meiscope/api", f.kv2+"/data/other/api"
	caps, err := rd.Capabilities(ctx(t), []string{ok, other})
	if err != nil || strings.Join(caps[ok], ",") != "read" || strings.Join(caps[other], ",") != "deny" {
		t.Fatalf("rights %v %v", caps, err)
	}
}

// Case 3. Steps: read; seal the server; read; unseal; read. Expected: the
// read while sealed fails (server), no old value is given; after unseal the
// same reader works again with the current value.
func TestSealAndUnseal(t *testing.T) {
	s := start(t)
	if !s.openBao {
		t.Skip("needs control of the server: NOT VERIFIED on an external server")
	}
	f := setup(t, s, "")
	r := f.newRole(t, nil)
	rd := f.mustReader(t, r, nil)
	if _, err := rd.Read(ctx(t), "api_token", f.entry(2, "meiscope/api")); err != nil {
		t.Fatal(err)
	}
	s.call(t, s.addr, "", http.MethodPut, "sys/seal", nil, nil)
	got, err := rd.Read(ctx(t), "api_token", f.entry(2, "meiscope/api"))
	if err == nil || !got.Empty() || vault.ErrorClass(err) != "server" {
		t.Fatalf("sealed: %q %v", vault.ErrorClass(err), err)
	}
	s.unseal(t, s.addr)
	s.waitHealth(t, s.addr, http.StatusOK)
	f.put(t, f.kv2, 2, "meiscope/api", "token", "after-"+randomHex(8))
	var last error
	for range 30 { // the active node takes a moment to serve again
		got, last = rd.Read(ctx(t), "api_token", f.entry(2, "meiscope/api"))
		if last == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if last != nil || got.Reveal() != f.value(t, 2, "meiscope/api") {
		t.Fatalf("after unseal: %v", last)
	}
}

// Case 4. Steps: sign in; destroy the secret id; a new reader (a command)
// with the same count file signs in; again at once with the same value; then
// a new secret id is set; then a role bound to another network.
// Expected: the destroyed id is refused (sign-in); the same value is not
// sent again at once (ErrSignInWait, nothing sent); the changed value is tried
// at once and works; the bound role is refused. The role is never locked.
func TestSecretIDs(t *testing.T) {
	f := setup(t, start(t), "")
	r := f.newRole(t, nil)
	dir := t.TempDir()
	rd, err := f.reader(t, r, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api")); err != nil {
		t.Fatal(err)
	}
	rd.Close()
	f.destroySecretID(t, r)
	rd, err = f.reader(t, r, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api"))
	if vault.ErrorClass(err) != "sign-in" {
		t.Fatalf("destroyed secret id: %q %v", vault.ErrorClass(err), err)
	}
	noSecret(t, err, r)
	rd.Close()
	rd, err = f.reader(t, r, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api")); !errors.Is(err, vault.ErrSignInWait) {
		t.Fatalf("same value again at once: %v", err)
	}
	f.newSecretID(t, r)
	if _, err := rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api")); err != nil {
		t.Fatalf("new secret id: %v", err)
	}
	if _, err := os.Stat(dir + "/" + vault.CountFile); err != nil {
		t.Fatalf("count file: %v", err)
	}

	bound := f.newRole(t, map[string]any{"secret_id_bound_cidrs": []string{"192.0.2.0/24"}, "token_bound_cidrs": []string{"192.0.2.0/24"}})
	rb := f.mustReader(t, bound, nil)
	_, err = rb.Read(ctx(t), "api_token", f.entry(1, "meiscope/api"))
	if vault.ErrorClass(err) != "sign-in" {
		t.Fatalf("bound to another network: %q %v", vault.ErrorClass(err), err)
	}
	noSecret(t, err, bound)
}

// Case 5. Steps: the CA of another server; a listener with an expired
// certificate; the address by IP, which the certificate does not name; an
// https address on a plain listener; an http:// address. Expected: each
// fails with class tls and its own reason, no sign-in counted; http:// is
// refused when the reader is made.
func TestConnectionRules(t *testing.T) {
	s := start(t)
	f := setup(t, s, "")
	r := f.newRole(t, nil)
	other := newCA(t, "Another CA")
	type tc struct {
		name, addr, ca, want string
	}
	cases := []tc{{"wrong CA", s.addr, other.pem, "certificate"}}
	if s.openBao {
		cases = append(cases,
			tc{"expired certificate", s.oldAddr, s.caPEM, "not valid"},
			tc{"wrong host name", s.ipAddr, s.caPEM, "host name"},
			tc{"plain http behind https", s.plainAddr, s.caPEM, "plain http"},
		)
	} else {
		t.Log("expired certificate, wrong host name and plain listener: needs control of the server, NOT VERIFIED here")
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			rd, err := f.reader(t, r, dir, func(cf *vault.Config, _ *vault.Options) {
				cf.HashiCorp.Address, cf.HashiCorp.CAPEM = c.addr, c.ca
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api"))
			if vault.ErrorClass(err) != "tls" || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%q %v", vault.ErrorClass(err), err)
			}
			noSecret(t, err, r)
		})
	}
	if _, err := f.reader(t, r, t.TempDir(), func(cf *vault.Config, _ *vault.Options) {
		cf.HashiCorp.Address = strings.Replace(s.addr, "https://", "http://", 1)
	}); err == nil {
		t.Fatal("http:// accepted")
	}
	// The role still signs in: nothing above was counted as a refusal by the vault.
	if _, err := f.mustReader(t, r, nil).Read(ctx(t), "api_token", f.entry(1, "meiscope/api")); err != nil {
		t.Fatal(err)
	}
}

// tokens lists the accessors of the live tokens of role r.
func (f *fixture) tokens(t *testing.T, r *role) []string {
	t.Helper()
	var list struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	f.s.call(t, f.s.addr, f.ns, "LIST", "auth/token/accessors", nil, &list)
	var out []string
	for _, acc := range list.Data.Keys {
		var look struct {
			Data struct {
				Meta map[string]string `json:"meta"`
			} `json:"data"`
		}
		if _, err := f.s.try(f.s.addr, f.ns, http.MethodPost, "auth/token/lookup-accessor", map[string]string{"accessor": acc}, &look); err != nil {
			continue // ended in between
		}
		if look.Data.Meta["role_name"] == r.name {
			out = append(out, acc)
		}
	}
	return out
}

// Case 6, and a revoked token. Steps: read; revoke the token from outside;
// read; close the reader. Expected: after the outside revoke one new
// sign-in and the read works; after Close no token of the role is alive
// (checked by accessor).
func TestTokenLife(t *testing.T) {
	f := setup(t, start(t), "")
	r := f.newRole(t, nil)
	rd := f.mustReader(t, r, nil)
	if _, err := rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api")); err != nil {
		t.Fatal(err)
	}
	live := f.tokens(t, r)
	if len(live) != 1 {
		t.Fatalf("%d tokens after one sign-in", len(live))
	}
	f.s.call(t, f.s.addr, f.ns, http.MethodPost, "auth/token/revoke-accessor", map[string]string{"accessor": live[0]}, nil)
	if _, err := rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api")); err != nil {
		t.Fatalf("after an outside revoke: %v", err)
	}
	if n := len(f.tokens(t, r)); n != 1 {
		t.Fatalf("%d tokens after the new sign-in", n)
	}
	rd.Close()
	if n := len(f.tokens(t, r)); n != 0 {
		t.Fatalf("%d tokens alive after Close", n)
	}
}

// Case 7 (OpenBao only). Steps: a second raft node joins and is a standby;
// the reader is pointed at the standby. Expected: if the standby redirects,
// the reader refuses the redirect (class redirect) and the role's token is not
// sent on: no token of the role is alive. If the standby forwards (OpenBao
// 2.7.4 does), the read through it must work, and the log says that the
// redirect case was not shown.
func TestStandby(t *testing.T) {
	s := start(t)
	if !s.openBao {
		t.Skip("needs a second node: NOT VERIFIED on an external server")
	}
	f := setup(t, s, "")
	port := s.run(t, 2)
	standby := "https://localhost:" + port["8200"]
	s.waitAnswers(t, standby)
	s.call(t, standby, "", http.MethodPost, "sys/storage/raft/join", map[string]string{
		"leader_api_addr": "https://" + s.name + "-1:8200", "leader_ca_cert": s.caPEM,
	}, nil)
	for range 60 {
		if c, _ := s.try(standby, "", http.MethodPut, "sys/unseal", map[string]string{"key": s.unsealKey}, nil); c == http.StatusOK {
			if h, _ := s.try(standby, "", http.MethodGet, "sys/health", nil, nil); h == http.StatusTooManyRequests {
				break
			}
		}
		time.Sleep(time.Second)
	}
	s.waitHealth(t, standby, http.StatusTooManyRequests)
	r := f.newRole(t, nil)
	code, _ := s.try(standby, "", http.MethodPost, "auth/"+f.auth+"/login", map[string]string{"role_id": "x", "secret_id": "y"}, nil)
	rd := f.mustReader(t, r, func(c *vault.Config, _ *vault.Options) { c.HashiCorp.Address = standby })
	got, err := rd.Read(ctx(t), "api_token", f.entry(1, "meiscope/api"))
	if code != http.StatusTemporaryRedirect {
		// This server forwards: the reader must then work through the standby.
		t.Logf("the standby answers a sign-in with HTTP %d (forwards), not a redirect: the redirect case is NOT VERIFIED with this server", code)
		if err != nil || got.Reveal() != f.value(t, 1, "meiscope/api") {
			t.Fatalf("through a forwarding standby: %v", err)
		}
		return
	}
	if vault.ErrorClass(err) != "redirect" {
		t.Fatalf("standby: %q %v", vault.ErrorClass(err), err)
	}
	if n := len(f.tokens(t, r)); n != 0 {
		t.Fatalf("%d tokens of the role alive: the sign-in went on", n)
	}
}
