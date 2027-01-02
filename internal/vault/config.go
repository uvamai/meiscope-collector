// Package vault reads credentials from the customer's vault, as set up in one
// local file. The file says which credential names come from the vault and
// where they are; it holds no secret. Nothing the core sends has any
// influence on it.
package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/uvamai/meiscope-collector/internal/cabundle"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/platform"
)

// Limits of the setup.
const (
	// MaxFile is the size limit of the file; an own CA is part of it.
	MaxFile = 256 << 10
	// MaxEntries is the number of credentials it can list.
	MaxEntries = 64
	maxParts   = 8
	version    = 1
)

// How the vault is reached.
const (
	ProxyDirect    = "direct"
	ProxyCollector = "collector"
)

// How the collector signs in to Azure.
const (
	AuthManagedIdentity = "managed_identity"
	AuthClientSecret    = "client_secret"
)

// Config is the setup: one vault and the credentials that come from it.
type Config struct {
	Version     int              `json:"version"`
	HashiCorp   *HashiCorp       `json:"hashicorp,omitempty"`
	Azure       *Azure           `json:"azure,omitempty"`
	Credentials map[string]Entry `json:"credentials"`
}

// Connection is what both kinds of vault have in common.
type Connection struct {
	// CAFile names a file with the CA certificates that replace the system's
	// roots. Only the file the admin writes has it; the installed setup has
	// the certificates themselves in CAPEM.
	CAFile string `json:"ca_file,omitempty"`
	CAPEM  string `json:"ca_pem,omitempty"`
	Proxy  string `json:"proxy,omitempty"`
}

// HashiCorp is a HashiCorp Vault or OpenBao server with an AppRole.
type HashiCorp struct {
	Connection
	Address   string `json:"address"`
	Namespace string `json:"namespace,omitempty"`
	AuthMount string `json:"auth_mount,omitempty"`
	RoleID    string `json:"role_id"`
}

// Azure is an Azure Key Vault.
type Azure struct {
	Connection
	Vault    string `json:"vault"`
	Auth     string `json:"auth"`
	TenantID string `json:"tenant_id,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

// Entry says where one credential is.
type Entry struct {
	// HashiCorp Vault: secrets engine, its version, path and field.
	Mount string `json:"mount,omitempty"`
	KV    int    `json:"kv,omitempty"`
	Path  string `json:"path,omitempty"`
	Field string `json:"field,omitempty"`
	// Azure Key Vault: name of the secret.
	Secret string `json:"secret,omitempty"`
	// For is the only part of the collector that may use the credential.
	For string `json:"for,omitempty"`
}

// Env is what the setup must fit on this host.
type Env struct {
	// ProxyURL is the proxy the collector uses for its other connections.
	ProxyURL string
	// ProxyRef is the name of the login for that proxy.
	ProxyRef string
	// OwnRefs are further names of the collector's own secrets.
	OwnRefs []string
}

func (e Env) reserved(ref string) bool {
	return credential.Reserved(ref) || slices.Contains(e.OwnRefs, ref)
}

var (
	partPattern    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	ipv6Pattern    = regexp.MustCompile(`^[0-9A-Fa-f:.]{2,45}$`)
	guidPattern    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	tenantPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	azureVault     = regexp.MustCompile(`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`)
	azureSecret    = regexp.MustCompile(`^[0-9A-Za-z-]{1,127}$`)
	adapterPattern = regexp.MustCompile(`^adapter:[a-z][a-z0-9_-]{0,63}$`)
)

// Parse reads and checks a setup. It is strict: what it does not know is an
// error, so that a slip of the pen does not go unnoticed. Errors name fields
// and credential names, never the content of a field.
func Parse(b []byte, env Env) (*Config, error) {
	if len(b) > MaxFile {
		return nil, fmt.Errorf("larger than %d KiB", MaxFile>>10)
	}
	for _, mark := range []string{"\xef\xbb\xbf", "\xff\xfe", "\xfe\xff"} {
		if bytes.HasPrefix(b, []byte(mark)) {
			return nil, errors.New("starts with a byte order mark: save it as UTF-8 without one")
		}
	}
	if err := strictKeys(b); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var c Config
	if err := d.Decode(&c); err != nil {
		return nil, jsonError(err)
	}
	if err := c.check(env); err != nil {
		return nil, err
	}
	return &c, nil
}

// jsonError describes a decoder's error without the content it met.
func jsonError(err error) error {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntax):
		return fmt.Errorf("not valid JSON at byte %d", syntax.Offset)
	case errors.As(err, &typ):
		return fmt.Errorf("%s: wrong type, want %s", strconv.QuoteToASCII(platform.Clip(typ.Field, 100)), typ.Type)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		k, uerr := strconv.Unquote(strings.TrimPrefix(err.Error(), "json: unknown field "))
		if uerr != nil {
			return errors.New("unknown field")
		}
		return errors.New("unknown field " + quoteKey(k))
	}
	return errors.New("not valid JSON")
}

// quoteKey is a name from the file as a message shows it: a slip of the pen can
// make a long text or a secret a name.
func quoteKey(k string) string { return strconv.QuoteToASCII(platform.Clip(k, 40)) }

// strictKeys refuses what encoding/json lets pass: a key given twice, a key in
// another case, a letter it takes for another one, and text after the end.
func strictKeys(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := walk(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("text after the end of the JSON object")
	}
	return nil
}

func walk(d *json.Decoder, depth int) error {
	if depth > 4 {
		return errors.New("nested too deeply")
	}
	t, err := d.Token()
	if err != nil {
		return jsonError(err)
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			t, err := d.Token()
			if err != nil {
				return jsonError(err)
			}
			k, _ := t.(string)
			if strings.ContainsFunc(k, func(c rune) bool { return c >= utf8.RuneSelf || c >= 'A' && c <= 'Z' }) {
				return fmt.Errorf("%s: write names in lower case, with the letters a to z only", quoteKey(k))
			}
			if seen[k] {
				return fmt.Errorf("%s is there twice", quoteKey(k))
			}
			seen[k] = true
		}
		if err := walk(d, depth+1); err != nil {
			return err
		}
	}
	if _, err := d.Token(); err != nil {
		return jsonError(err)
	}
	return nil
}

// Install returns the setup as it is installed: with the CA certificates in
// place of the name of their file, which is relative to dir.
func (c *Config) Install(dir string, env Env) ([]byte, error) {
	if conn := c.Connection(); conn.CAFile != "" {
		p := conn.CAFile
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		b, err := readAdmin(p, MaxFile/2)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		if err := cabundle.Check(b); err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		conn.CAFile, conn.CAPEM = "", string(b)
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := Parse(b, env); err != nil { // what the next start will do
		return nil, err
	}
	return append(b, '\n'), nil
}

// Names returns the credentials that come from the vault, sorted.
func (c *Config) Names() []string { return slices.Sorted(maps.Keys(c.Credentials)) }

// Address is the vault's https://host[:port], as logs and /status show it.
func (c *Config) Address() string {
	if c.Azure != nil {
		return "https://" + AzureHost(c.Azure)
	}
	return c.HashiCorp.Address
}

// Connection returns the connection settings of the vault.
func (c *Config) Connection() *Connection {
	if c.Azure != nil {
		return &c.Azure.Connection
	}
	return &c.HashiCorp.Connection
}

func (c *Config) check(env Env) error {
	if c.Version != version {
		return fmt.Errorf("version: want %d", version)
	}
	if (c.HashiCorp == nil) == (c.Azure == nil) {
		return errors.New(`want one of "hashicorp" and "azure"`)
	}
	var err error
	if c.HashiCorp != nil {
		err = c.HashiCorp.check()
	} else {
		err = c.Azure.check()
	}
	if err != nil {
		return err
	}
	if n := len(c.Credentials); n == 0 || n > MaxEntries {
		return fmt.Errorf("credentials: want 1 to %d entries", MaxEntries)
	}
	for _, name := range c.Names() {
		if err := c.checkEntry(name, c.Credentials[name], env); err != nil {
			return fmt.Errorf("credentials: %s: %w", quoteKey(name), err)
		}
	}
	return c.checkConnection(env)
}

func (h *HashiCorp) check() error {
	u, err := url.Parse(h.Address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		strings.ContainsAny(h.Address, "?#") || !validHost(u) {
		return errors.New("hashicorp: address: want https://host:port and nothing else")
	}
	h.Address = "https://" + u.Host
	if h.AuthMount == "" {
		h.AuthMount = "approle"
	}
	if h.Proxy == "" {
		h.Proxy = ProxyDirect
	}
	if h.Namespace != "" && !validPath(h.Namespace) {
		return errors.New("hashicorp: namespace: " + wantPath)
	}
	if !validPath(h.AuthMount) {
		return errors.New("hashicorp: auth_mount: " + wantPath)
	}
	if !partPattern.MatchString(h.RoleID) {
		return errors.New("hashicorp: role_id: letters, digits, dots, hyphens and underscores only, at most 128")
	}
	return nil
}

func validHost(u *url.URL) bool {
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		if !ipv6Pattern.MatchString(host) {
			return false
		}
	} else if !hostPattern.MatchString(host) {
		return false
	}
	if u.Port() == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	p, err := strconv.Atoi(u.Port())
	return err == nil && p > 0 && p < 1<<16
}

const wantPath = "want parts of letters, digits, dots, hyphens and underscores, separated by /, at most 8"

// validPath accepts parts that stay what they are in a URL.
func validPath(p string) bool {
	parts := strings.Split(p, "/")
	if len(parts) > maxParts {
		return false
	}
	return !slices.ContainsFunc(parts, func(s string) bool { return s == "." || s == ".." || !partPattern.MatchString(s) })
}

func (a *Azure) check() error {
	if a.Proxy == "" {
		a.Proxy = ProxyCollector
	}
	if !azureVault.MatchString(a.Vault) {
		return errors.New("azure: vault: want the name of the Key Vault, without the domain")
	}
	if a.ClientID != "" && !guidPattern.MatchString(a.ClientID) {
		return errors.New("azure: client_id: want a GUID")
	}
	switch a.Auth {
	case AuthManagedIdentity:
		if a.TenantID != "" {
			return errors.New("azure: tenant_id is not used with managed_identity")
		}
	case AuthClientSecret:
		if !tenantPattern.MatchString(a.TenantID) || a.ClientID == "" {
			return errors.New("azure: client_secret needs tenant_id and client_id")
		}
	default:
		return errors.New("azure: auth: want managed_identity or client_secret")
	}
	return nil
}

// notSecrets are parts of a mount that lead to the vault's own administration.
var notSecrets = []string{"sys", "auth", "identity", "cubbyhole"}

func (c *Config) checkEntry(name string, e Entry, env Env) error {
	if !credential.ValidRef(name) {
		return errors.New("not a credential name: want lower-case letters, digits and underscores, starting with a letter, at most 64")
	}
	if env.reserved(name) {
		return credential.ErrReserved
	}
	if c.Azure != nil {
		if e.Mount != "" || e.KV != 0 || e.Path != "" || e.Field != "" {
			return errors.New("mount, kv, path and field are for a HashiCorp Vault")
		}
		if !azureSecret.MatchString(e.Secret) {
			return errors.New("secret: letters, digits and hyphens only, at most 127")
		}
	} else {
		switch {
		case e.Secret != "":
			return errors.New("secret is for an Azure Key Vault")
		case !validPath(e.Mount):
			return errors.New("mount: " + wantPath)
		case slices.ContainsFunc(strings.Split(e.Mount, "/"), func(p string) bool { return slices.Contains(notSecrets, strings.ToLower(p)) }):
			return fmt.Errorf("mount: must not contain %s", strings.Join(notSecrets, ", "))
		case e.KV != 1 && e.KV != 2:
			return errors.New("kv: want 1 or 2, the version of the secrets engine")
		case !validPath(e.Path):
			return errors.New("path: " + wantPath)
		case !partPattern.MatchString(e.Field):
			return errors.New("field: letters, digits, dots, hyphens and underscores only, at most 128")
		}
	}
	return checkFor(name, e.For, env)
}

func checkFor(name, user string, env Env) error {
	want := ""
	switch {
	case name == env.ProxyRef:
		want = credential.UserProxy
	case strings.HasPrefix(name, "adcs_"):
		want = credential.UserADCS
	}
	if want != "" && user != want {
		return fmt.Errorf("for: must be %q", want)
	}
	switch user {
	case "", credential.UserProxy, credential.UserCT, credential.UserADCS:
		return nil
	}
	if !adapterPattern.MatchString(user) {
		return errors.New("for: want proxy, ct, adcs or adapter:NAME")
	}
	return nil
}

func (c *Config) checkConnection(env Env) error {
	conn := c.Connection()
	if conn.CAFile != "" && conn.CAPEM != "" {
		return errors.New("give ca_file or ca_pem, not both")
	}
	if conn.CAPEM != "" {
		if err := cabundle.Check([]byte(conn.CAPEM)); err != nil {
			return fmt.Errorf("the vault's CA: %w", err)
		}
	}
	switch conn.Proxy {
	case ProxyDirect:
		return nil
	case ProxyCollector:
	default:
		return errors.New("proxy: want direct or collector")
	}
	for _, name := range c.Names() {
		if name == env.ProxyRef || c.Credentials[name].For == credential.UserProxy {
			return fmt.Errorf("%s is the login for the proxy, and the vault is reached through that proxy: keep the login in the credential file, or set proxy to direct", name)
		}
	}
	if (conn.CAFile != "" || conn.CAPEM != "") && strings.HasPrefix(strings.ToLower(env.ProxyURL), "https:") {
		return errors.New("ca_file cannot be used with an https:// proxy: use an http:// proxy address or leave ca_file out")
	}
	return nil
}
