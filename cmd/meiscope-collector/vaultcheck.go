package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/vault"
)

// vaultNoPause is set while credential check runs: every read asks the vault.
var vaultNoPause atomic.Bool

// checkReader is what credential check needs of a reader.
type checkReader interface {
	vault.Reader
	SignIn(ctx context.Context) error
	LastSignIn() vault.SignInInfo
	ReadVersion(ctx context.Context, name string, e vault.Entry) (credential.Secret, int, error)
	Capabilities(ctx context.Context, paths []string) (map[string][]string, error)
	Close()
}

// checkResult is the answer of credential check; --json prints it as it is.
// It holds no value, token, secret id or role id. The admin sees mount, path
// and field, which the service log never shows.
type checkResult struct {
	Vault  checkVault  `json:"vault"`
	Rights string      `json:"rights"` // ok, not_checked, more_than_read, or empty without a sign-in
	Extra  []string    `json:"more_than_read,omitempty"`
	Names  []checkName `json:"names"`
}

type checkVault struct {
	Address  string `json:"address"`
	Issuer   string `json:"issuer,omitempty"`
	SignIn   string `json:"sign_in"` // ok or failed
	TokenTTL int64  `json:"token_ttl_seconds,omitempty"`
	Error    string `json:"error,omitempty"`
}

type checkName struct {
	Name    string `json:"name"`
	Result  string `json:"result"` // works or failed
	Mount   string `json:"mount,omitempty"`
	Path    string `json:"path,omitempty"`
	Field   string `json:"field,omitempty"`
	Version int    `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// errCheckFailed ends credential check with a code other than 0.
var errCheckFailed = errors.New("not every credential works")

// checkTime bounds credential check as a whole.
const checkTime = 5 * time.Minute

// vaultCheck signs in, reads every listed name (or the ones named), drops the
// values and revokes the token.
func vaultCheck(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, file credential.FileSource) error {
	flags := flag.NewFlagSet("credential check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	asJSON := flags.Bool("json", false, "print the result as JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	names := flags.Args()
	if len(names) > 0 { // flags after the names, too
		if err := flags.Parse(names[1:]); err != nil {
			return err
		}
		names = append(names[:1:1], flags.Args()...)
	}
	conf, err := vault.Load(stateDir(getenv), vaultEnv(getenv))
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New(`no vault setup is installed: every credential comes from the credential file ("credential list" shows them)`)
	}
	if err != nil {
		return err
	}
	for _, n := range names {
		if _, ok := conf.Credentials[n]; !ok {
			return fmt.Errorf("credential %s is not in the vault setup; nothing was tried", n)
		}
	}
	if len(names) == 0 {
		names = conf.Names()
	}
	vaultNoPause.Store(true)
	defer vaultNoPause.Store(false)
	r, err := newVaultReader(conf, getenv, file.Get, file)
	if err != nil {
		return err
	}
	cr, ok := r.(checkReader)
	if !ok {
		return vault.ErrNoReader
	}
	defer cr.Close() // revokes the token
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	res := runCheck(ctx, conf, names, cr, file)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else {
		printCheck(stdout, res)
	}
	if !res.allWork() {
		return errCheckFailed
	}
	return nil
}

// allWork: the check ends with 0 only if the sign-in and every name work.
func (res checkResult) allWork() bool {
	if res.Vault.SignIn != "ok" {
		return false
	}
	for _, n := range res.Names {
		if n.Result != "works" {
			return false
		}
	}
	return true
}

func runCheck(ctx context.Context, conf *vault.Config, names []string, r checkReader, file credential.FileSource) checkResult {
	res := checkResult{Vault: checkVault{Address: conf.HashiCorp.Address}}
	inFile := map[string]bool{}
	if c, err := file.Contents(); err == nil {
		for _, n := range c.Refs() {
			inFile[n] = true
		}
	}
	signIn := r.SignIn(ctx)
	info := r.LastSignIn()
	res.Vault.Issuer = info.Issuer
	if signIn != nil {
		res.Vault.SignIn, res.Vault.Error = "failed", signIn.Error()
	} else {
		res.Vault.SignIn, res.Vault.TokenTTL = "ok", int64(info.TokenTTL/time.Second)
		res.Rights, res.Extra = rights(ctx, conf, names, r)
	}
	for _, n := range names {
		e := conf.Credentials[n]
		cn := checkName{Name: n, Mount: e.Mount, Path: e.Path, Field: e.Field}
		switch {
		case signIn != nil:
			cn.Result, cn.Error = "failed", "no sign-in"
		case inFile[n]:
			cn.Result, cn.Error = "failed", fmt.Sprintf("%s: delete it from the credential file with \"credential delete %s\"", vault.ErrBoth, n)
		default:
			v, version, err := r.ReadVersion(ctx, n, e)
			if err != nil {
				cn.Result, cn.Error = "failed", err.Error()
			} else {
				cn.Result, cn.Version = "works", version
			}
			_ = v // dropped
		}
		res.Names = append(res.Names, cn)
	}
	return res
}

// rights asks the vault what the token may do on the listed paths. Anything
// but read (and list) is more than the collector needs.
func rights(ctx context.Context, conf *vault.Config, names []string, r checkReader) (string, []string) {
	paths := make([]string, 0, len(names))
	byPath := map[string]string{}
	for _, n := range names {
		e := conf.Credentials[n]
		p := e.Mount + "/" + e.Path
		if e.KV == 2 {
			p = e.Mount + "/data/" + e.Path
		}
		paths = append(paths, p)
		byPath[p] = n
	}
	caps, err := r.Capabilities(ctx, paths)
	if err != nil {
		return "not_checked", nil
	}
	var extra []string
	for _, p := range paths {
		for _, c := range caps[p] {
			if c != "read" && c != "list" && c != "deny" { // deny: the read itself then fails
				extra = append(extra, fmt.Sprintf("%s: %s", byPath[p], c))
			}
		}
	}
	slices.Sort(extra)
	extra = slices.Compact(extra)
	if len(extra) > 0 {
		return "more_than_read", extra
	}
	return "ok", nil
}

func printCheck(w io.Writer, res checkResult) {
	host := vaultOrigin(res.Vault.Address)
	if res.Vault.SignIn == "ok" {
		issuer := ""
		if res.Vault.Issuer != "" {
			issuer = " (issuer: " + res.Vault.Issuer + ")"
		}
		fmt.Fprintf(w, "vault %s: certificate ok%s, sign-in ok, token valid %s\n", host, issuer, time.Duration(res.Vault.TokenTTL)*time.Second)
		switch res.Rights {
		case "not_checked":
			fmt.Fprintln(w, "rights not checked: the vault does not allow sys/capabilities-self")
		case "more_than_read":
			fmt.Fprintf(w, "WARNING: the sign-in may do more than read: %s. Give the role a policy that only reads the listed secrets\n", strings.Join(res.Extra, ", "))
		}
	} else {
		fmt.Fprintf(w, "vault %s: sign-in FAILED: %s\n", host, res.Vault.Error)
	}
	width := 0
	for _, n := range res.Names {
		width = max(width, len(n.Name))
	}
	for _, n := range res.Names {
		where := n.Mount + "/" + n.Path + ", field " + n.Field
		if n.Result == "works" {
			if n.Version > 0 {
				where += fmt.Sprintf(", version %d", n.Version)
			}
			fmt.Fprintf(w, "%-*s  works   %s\n", width, n.Name, where)
		} else {
			fmt.Fprintf(w, "%-*s  FAILED  %s (%s)\n", width, n.Name, n.Error, where)
		}
	}
}

// listCredentials prints every name with its source: file, vault, or both
// (then neither is used until the file's value is deleted). A name of the file
// that is not a valid name is printed escaped.
func listCredentials(stdout, stderr io.Writer, getenv func(string) string, file credential.FileSource) error {
	refs, err := file.Refs()
	if err != nil {
		return err
	}
	source := map[string]string{}
	for _, r := range refs {
		source[r] = "file"
	}
	conf, err := vault.Load(stateDir(getenv), vaultEnv(getenv))
	switch {
	case err == nil:
		for _, n := range conf.Names() {
			if source[n] == "file" {
				source[n] = "both"
			} else {
				source[n] = "vault"
			}
		}
	case !errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(stderr, "%v: the names that come from the vault are not shown\n", err)
	}
	both := []string{}
	for _, n := range slices.Sorted(maps.Keys(source)) {
		fmt.Fprintf(stdout, "%-5s  %s\n", source[n], showRef(n))
		if source[n] == "both" {
			both = append(both, n)
		}
	}
	if len(both) > 0 {
		fmt.Fprintf(stderr, "in the vault setup and in the credential file, so not used: %s; delete them from the file with \"credential delete NAME\"\n", strings.Join(both, ", "))
	}
	return nil
}
