package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/testpki"
)

const (
	guid     = "11111111-2222-4333-8444-555555555555"
	hashi    = `{"version":1,"hashicorp":{"address":"https://vault.example.com:8200","role_id":"role-1"},"credentials":{"api_token":{"mount":"secret","kv":2,"path":"meiscope/api","field":"token"}}}`
	azureMI  = `{"version":1,"azure":{"vault":"kv-meiscope","auth":"managed_identity"},"credentials":{"api_token":{"secret":"api-token"}}}`
	azureApp = `{"version":1,"azure":{"vault":"kv-meiscope","auth":"client_secret","tenant_id":"example.com","client_id":"` + guid + `"},"credentials":{"api_token":{"secret":"api-token"}}}`
)

func TestParseAccepts(t *testing.T) {
	c, err := Parse([]byte(hashi), Env{})
	if err != nil {
		t.Fatal(err)
	}
	if c.HashiCorp.AuthMount != "approle" || c.HashiCorp.Proxy != ProxyDirect || c.HashiCorp.Address != "https://vault.example.com:8200" {
		t.Errorf("defaults: %+v", c.HashiCorp)
	}
	if c, err = Parse([]byte(azureMI), Env{}); err != nil || c.Azure.Proxy != ProxyCollector {
		t.Errorf("azure: %+v, %v", c, err)
	}
	for _, change := range [][2]string{
		{"vault.example.com:8200", "vault.example.com"},
		{"vault.example.com:8200", "10.0.0.7:8200/"},
		{"vault.example.com:8200", "[2001:db8::7]:8200"},
		{`"role_id"`, `"namespace":"team/a","auth_mount":"apps/approle","proxy":"collector","role_id"`},
		{`"kv":2`, `"kv":1`},
		{`"mount":"secret"`, `"mount":"team/sys-secrets"`},
		{`"token"}`, `"token","for":"ct"}`},
		{`"token"}`, `"token","for":"adapter:fleet_prod-1"}`},
	} {
		if _, err := Parse([]byte(replace(t, hashi, change)), Env{}); err != nil {
			t.Errorf("%s: %v", change[1], err)
		}
	}
	if _, err := Parse([]byte(azureApp), Env{}); err != nil {
		t.Errorf("azure with a client secret: %v", err)
	}
}

func replace(t *testing.T, s string, change [2]string) string {
	t.Helper()
	if strings.Count(s, change[0]) != 1 {
		t.Fatalf("%q is not once in the example", change[0])
	}
	return strings.Replace(s, change[0], change[1], 1)
}

func TestParseRefuses(t *testing.T) {
	many := make([]string, 0, MaxEntries+1)
	for i := range MaxEntries + 1 {
		many = append(many, fmt.Sprintf(`"c%d":{"mount":"secret","kv":2,"path":"p","field":"f"}`, i))
	}
	entry := `"api_token":{"mount":"secret","kv":2,"path":"meiscope/api","field":"token"}`
	long := strings.Repeat("a", 129)
	type test struct {
		change [2]string
		want   string
	}
	for base, tests := range map[string][]test{
		hashi: {
			{[2]string{`"version":1`, `"version":2`}, "version"},
			{[2]string{`"version":1,`, ``}, "version"},
			{[2]string{`"role_id"`, `"token":"x","role_id"`}, "unknown field"},
			{[2]string{`"role_id"`, `"addreſs":"https://other.example:1","role_id"`}, "letters a to z"},
			{[2]string{`"credentials"`, `"credentialſ":{},"credentials"`}, "letters a to z"},
			{[2]string{`"role_id"`, `"role\u005fid":"x","role_id"`}, "twice"},
			{[2]string{`"role_id"`, `"ROLE_ID":"x","role_id"`}, "lower case"},
			{[2]string{`"role_id"`, `"role_id":"x","role_id"`}, "twice"},
			{[2]string{entry, entry + "," + entry}, "twice"},
			{[2]string{`"token"}}}`, `"token"}}} {}`}, "after the end"},
			{[2]string{`"token"}}}`, `"token"}}`}, "not valid JSON"},
			{[2]string{`"kv":2`, `"kv":"2"`}, "wrong type"},
			{[2]string{`"kv":2`, `"kv":[[[[2]]]]`}, "too deeply"},
			{[2]string{`"credentials"`, `"azure":{"vault":"kv-x","auth":"managed_identity"},"credentials"`}, "want one of"},
			{[2]string{`https://`, `http://`}, "address"},
			{[2]string{`https://`, `https://user:pw@`}, "address"},
			{[2]string{`:8200"`, `:8200/v1"`}, "address"},
			{[2]string{`:8200"`, `:8200?"`}, "address"},
			{[2]string{`:8200"`, `:8200#x"`}, "address"},
			{[2]string{`:8200"`, `:0"`}, "address"},
			{[2]string{`:8200"`, `:65536"`}, "address"},
			{[2]string{`:8200"`, `:"`}, "address"},
			{[2]string{`vault.example.com:8200`, ``}, "address"},
			{[2]string{`vault.example.com:8200`, `vault%2eexample.com`}, "address"},
			{[2]string{`"role-1"`, `"role 1"`}, "role_id"},
			{[2]string{`"role-1"`, `""`}, "role_id"},
			{[2]string{`"role_id"`, `"namespace":"a//b","role_id"`}, "namespace"},
			{[2]string{`"role_id"`, `"namespace":"a/../b","role_id"`}, "namespace"},
			{[2]string{`"role_id"`, `"auth_mount":"/approle","role_id"`}, "auth_mount"},
			{[2]string{`"role_id"`, `"auth_mount":"a?b","role_id"`}, "auth_mount"},
			{[2]string{`"role_id"`, `"proxy":"none","role_id"`}, "proxy"},
			{[2]string{`"role_id"`, `"ca_pem":"no certificate","role_id"`}, "CA"},
			{[2]string{`"role_id"`, `"ca_pem":"x","ca_file":"y","role_id"`}, "not both"},
			{[2]string{entry, ``}, "1 to 64"},
			{[2]string{entry, strings.Join(many, ",")}, "1 to 64"},
			{[2]string{`"api_token"`, `"api-token"`}, "not a credential name"},
			{[2]string{`"mount":"secret"`, `"mount":"sys"`}, "must not contain"},
			{[2]string{`"mount":"secret"`, `"mount":"Sys"`}, "must not contain"},
			{[2]string{`"mount":"secret"`, `"mount":"ns1/sys"`}, "must not contain"},
			{[2]string{`"mount":"secret"`, `"mount":"auth/token"`}, "must not contain"},
			{[2]string{`"mount":"secret"`, `"mount":"identity"`}, "must not contain"},
			{[2]string{`"mount":"secret"`, `"mount":"cubbyhole"`}, "must not contain"},
			{[2]string{`"mount":"secret"`, `"mount":".."`}, "mount"},
			{[2]string{`"mount":"secret",`, ``}, "mount"},
			{[2]string{`"kv":2`, `"kv":3`}, "kv"},
			{[2]string{`"kv":2,`, ``}, "kv"},
			{[2]string{`meiscope/api`, `meiscope/../other`}, "path"},
			{[2]string{`meiscope/api`, `meiscope/.`}, "path"},
			{[2]string{`meiscope/api`, `meiscope%2fapi`}, "path"},
			{[2]string{`meiscope/api`, `a/b/c/d/e/f/g/h/i`}, "path"},
			{[2]string{`meiscope/api`, long}, "path"},
			{[2]string{`"token"}`, `"to ken"}`}, "field"},
			{[2]string{`"token"}`, `"token","secret":"x"}`}, "Azure"},
			{[2]string{`"token"}`, `"token","for":"receiver"}`}, "for"},
			{[2]string{`"token"}`, `"token","for":"adapter:"}`}, "for"},
			{[2]string{`"api_token"`, `"adcs_password"`}, `for: must be "adcs"`},
			{[2]string{`"api_token"`, `"proxy_login"`}, `for: must be "proxy"`},
			{[2]string{`"api_token"`, `"hostname_key"`}, "reserved"},
			{[2]string{`"api_token"`, `"hostname_key_previous"`}, "reserved"},
			{[2]string{`"api_token"`, `"buffer_key"`}, "reserved"},
			{[2]string{`"api_token"`, `"my_buffer_key"`}, "reserved"},
			{[2]string{`"api_token"`, `"vault_secret_id"`}, "reserved"},
			{[2]string{`"api_token"`, `"vault_client_secret"`}, "reserved"},
			{[2]string{`"api_token"`, `"signin_mark_key"`}, "reserved"},
		},
		azureMI: {
			{[2]string{`kv-meiscope`, `kv.example.com`}, "vault"},
			{[2]string{`managed_identity`, `password`}, "auth"},
			{[2]string{`managed_identity`, `client_secret`}, "tenant_id"},
			{[2]string{`"auth"`, `"tenant_id":"example.com","auth"`}, "tenant_id"},
			{[2]string{`"auth"`, `"client_id":"app","auth"`}, "client_id"},
			{[2]string{`"api-token"`, `"api/token"`}, "secret"},
			{[2]string{`"api-token"`, `"api-token","path":"x"`}, "HashiCorp"},
		},
		azureApp: {
			{[2]string{`example.com`, `../common`}, "tenant_id"},
			{[2]string{guid, ``}, "client_id"},
		},
	} {
		for _, c := range tests {
			_, err := Parse([]byte(replace(t, base, c.change)), Env{ProxyRef: "proxy_login", OwnRefs: []string{"my_buffer_key"}})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%.80q: %v, want %q", c.change[1], err, c.want)
			}
		}
	}
	if _, err := Parse(append([]byte(hashi), make([]byte, MaxFile)...), Env{}); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("too large: %v", err)
	}
	for _, s := range []string{"", "null", "[]", "1"} {
		if _, err := Parse([]byte(s), Env{}); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// TestParseErrorsNameNoContent: where things are in the vault stays out of
// errors, which end up in logs.
func TestParseErrorsNameNoContent(t *testing.T) {
	for _, change := range [][2]string{
		{"meiscope/api", "synthetic path"},
		{`"secret"`, `"synthetic mount"`},
		{`"token"`, `"synthetic field"`},
		{"role-1", "synthetic role"},
		{"https://vault", "ftp://synthetic"},
		{`"kv":2`, `"kv":"synthetic"`},
	} {
		_, err := Parse([]byte(replace(t, hashi, change)), Env{})
		if err == nil || strings.Contains(err.Error(), "synthetic") {
			t.Errorf("%s: %v", change[1], err)
		}
	}
}

// TestParseErrorsAreShort: a slip of the pen can make a secret or a long text a
// field name.
func TestParseErrorsAreShort(t *testing.T) {
	long := strings.Repeat("s", 200_000)
	for _, change := range [][2]string{
		{`"role_id"`, `"` + long + `":"x","role_id"`},
		{`"role_id"`, `"` + strings.ToUpper(long) + `":"x","role_id"`},
		{`"role_id"`, `"` + long[:100_000] + `":1,"` + long[:100_000] + `":1,"role_id"`},
		{`"api_token"`, `"` + long + `"`},
		{`"api_token":{`, `"` + long + `":{"kv":"x"},"api_token":{`},
	} {
		if _, err := Parse([]byte(replace(t, hashi, change)), Env{}); err == nil || len(err.Error()) > 300 {
			t.Errorf("%.30s: a message of %d characters", change[1], len(fmt.Sprint(err)))
		}
	}
}

func TestParseNamesAByteOrderMark(t *testing.T) {
	for _, mark := range []string{"\xef\xbb\xbf", "\xff\xfe", "\xfe\xff"} {
		if _, err := Parse([]byte(mark+hashi), Env{}); err == nil || !strings.Contains(err.Error(), "byte order mark") {
			t.Errorf("%x: %v", mark, err)
		}
	}
}

func TestProxyRules(t *testing.T) {
	ca := testpki.PEM(testpki.NewRoot(t, "vault", time.Now()).Cert)
	pem, _ := json.Marshal(ca)
	collector := replace(t, hashi, [2]string{`"role_id"`, `"proxy":"collector","role_id"`})
	withCA := replace(t, collector, [2]string{`"role_id"`, `"ca_pem":` + string(pem) + `,"role_id"`})
	login := replace(t, collector, [2]string{`"token"}`, `"token","for":"proxy"}`})
	for name, c := range map[string]struct {
		setup string
		env   Env
		want  string // "" is accepted
	}{
		"own CA, http proxy":              {withCA, Env{ProxyURL: "http://proxy:3128"}, ""},
		"own CA, https proxy":             {withCA, Env{ProxyURL: "HTTPS://proxy:3128"}, "https:// proxy"},
		"https proxy, no own CA":          {collector, Env{ProxyURL: "https://proxy:3128"}, ""},
		"own CA, https proxy not used":    {replace(t, withCA, [2]string{`"collector"`, `"direct"`}), Env{ProxyURL: "https://proxy:3128"}, ""},
		"login through its own proxy":     {login, Env{ProxyRef: "api_token"}, "login for the proxy"},
		"the same, known by its use only": {login, Env{}, "login for the proxy"},
		"login, vault reached directly":   {replace(t, login, [2]string{`"collector"`, `"direct"`}), Env{ProxyRef: "api_token"}, ""},
	} {
		_, err := Parse([]byte(c.setup), c.env)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInstallTakesTheCAIntoTheSetup(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.PEM(testpki.NewRoot(t, "vault", time.Now()).Cert)
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.pem", ca)
	write("none.pem", "no certificate")
	write("large.pem", strings.Repeat("x", MaxFile/2+1))
	install := func(file string) ([]byte, error) {
		q, _ := json.Marshal(file)
		c, err := Parse([]byte(replace(t, hashi, [2]string{`"role_id"`, `"ca_file":` + string(q) + `,"role_id"`})), Env{})
		if err != nil {
			t.Fatal(err)
		}
		return c.Install(dir, Env{})
	}
	for _, name := range []string{"ca.pem", filepath.Join(dir, "ca.pem")} {
		b, err := install(name)
		if err != nil {
			t.Fatal(err)
		}
		write(FileName, string(b))
		c, err := Load(dir, Env{})
		if err != nil || c.HashiCorp.CAPEM != ca || c.HashiCorp.CAFile != "" || !slices.Equal(c.Names(), []string{"api_token"}) {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
	}
	for _, name := range []string{"none.pem", "large.pem", "missing.pem", "."} {
		if _, err := install(name); err == nil || !strings.Contains(err.Error(), "ca_file") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A file put there by hand, whose CA is only named.
	write(FileName, replace(t, hashi, [2]string{`"role_id"`, `"ca_file":"ca.pem","role_id"`}))
	if _, err := Load(dir, Env{}); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("not installed: %v", err)
	}
}

// TestInstallChecksWhatItWrites: with its CA inside, a setup can be larger than
// the next start reads.
func TestInstallChecksWhatItWrites(t *testing.T) {
	dir := t.TempDir()
	ca := testpki.PEM(testpki.NewRoot(t, "vault", time.Now()).Cert)
	ca = strings.Repeat(ca, MaxFile/2/len(ca))
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	part := strings.Repeat("a", 128)
	long := strings.Repeat(part+"/", maxParts-1) + part
	entries := make([]string, 0, MaxEntries)
	for i := range MaxEntries {
		entries = append(entries, fmt.Sprintf(`"c%d":{"mount":%q,"kv":2,"path":%q,"field":%q}`, i, long, long, part))
	}
	c, err := Parse([]byte(`{"version":1,"hashicorp":{"address":"https://vault.example.com","role_id":"r","ca_file":"ca.pem"},"credentials":{`+
		strings.Join(entries, ",")+`}}`), Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Install(dir, Env{}); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("%v", err)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{hashi, azureMI, azureApp} {
		f.Add([]byte(s))
	}
	env := Env{ProxyRef: "proxy_login"}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b, env)
		if err != nil {
			return
		}
		for _, n := range c.Names() {
			e := c.Credentials[n]
			for _, p := range strings.Split(e.Mount+"/"+e.Path, "/") {
				if p == ".." || p == "." || strings.ContainsAny(p, "%?#\\ \n") {
					t.Errorf("%s: part %q", n, p)
				}
			}
		}
		out, err := c.Install(".", env)
		if err != nil {
			if c.Connection().CAFile != "" || c.Connection().CAPEM != "" {
				return
			}
			t.Fatalf("accepted, but not as installed: %v", err)
		}
		if _, err := Parse(out, env); err != nil {
			t.Fatal(err)
		}
	})
}
