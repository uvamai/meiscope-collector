package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	Vault checkVault `json:"vault"`
	// Rights is ok, not_checked, more_than_read, reads_unlisted (a path that
	// is not listed can be read), cannot_read (no listed path can be read),
	// or empty without a sign-in.
	Rights      string      `json:"rights"`
	RightsError string      `json:"rights_error,omitempty"` // why not_checked
	Extra       []string    `json:"more_than_read,omitempty"`
	Unlisted    []string    `json:"reads_unlisted,omitempty"` // mounts
	Names       []checkName `json:"names"`
}

type checkVault struct {
	Address  string `json:"address"`
	Issuer   string `json:"issuer,omitempty"`
	SignIn   string `json:"sign_in"` // ok or failed
	TokenTTL int64  `json:"token_ttl_seconds,omitempty"`
	Error    string `json:"error,omitempty"`
	// Issuers: per host, the issuer of the certificate it showed (Azure: the
	// vault and Entra).
	Issuers map[string]string `json:"issuers,omitempty"`
}

type checkName struct {
	Name    string `json:"name"`
	Result  string `json:"result"` // works or failed
	Mount   string `json:"mount,omitempty"`
	Path    string `json:"path,omitempty"`
	Field   string `json:"field,omitempty"`
	Secret  string `json:"secret,omitempty"` // Azure Key Vault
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
	// Flags may also stand between and after the names.
	var names []string
	for rest := flags.Args(); len(rest) > 0; rest = flags.Args() {
		names = append(names, rest[0])
		if err := flags.Parse(rest[1:]); err != nil {
			return err
		}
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
	res := checkResult{Vault: checkVault{Address: conf.Address()}}
	inFile := map[string]bool{}
	if c, err := file.Contents(); err == nil {
		for _, n := range c.Refs() {
			inFile[n] = true
		}
	}
	var kvHint map[string]string
	signIn := r.SignIn(ctx)
	info := r.LastSignIn()
	res.Vault.Issuer = info.Issuer
	if signIn != nil {
		res.Vault.SignIn, res.Vault.Error = "failed", signIn.Error()
	} else {
		res.Vault.SignIn, res.Vault.TokenTTL = "ok", int64(info.TokenTTL/time.Second)
		if conf.Azure != nil {
			res.Rights, res.RightsError = "not_checked", vault.ErrNoRights.Error()
		} else {
			res.Rights, res.RightsError, res.Extra, res.Unlisted, kvHint = rights(ctx, conf, names, r)
		}
	}
	for _, n := range names {
		e := conf.Credentials[n]
		cn := checkName{Name: n, Mount: e.Mount, Path: e.Path, Field: e.Field, Secret: e.Secret}
		switch {
		case signIn != nil:
			cn.Result, cn.Error = "failed", "no sign-in"
		case inFile[n]:
			cn.Result, cn.Error = "failed", fmt.Sprintf("%s: delete it from the credential file with \"credential delete %s\"", vault.ErrBoth, n)
		default:
			v, version, err := r.ReadVersion(ctx, n, e)
			if err != nil {
				cn.Result, cn.Error = "failed", err.Error()
				if h := kvHint[n]; h != "" {
					cn.Error += "; " + h
				}
			} else {
				cn.Result, cn.Version = "works", version
			}
			_ = v // dropped
		}
		res.Names = append(res.Names, cn)
	}
	if is, ok := r.(interface{ Issuers() map[string]string }); ok {
		res.Vault.Issuers = is.Issuers()
	}
	return res
}

// rights asks the vault what the token may do, in one request (design
// section 9):
//   - on the listed paths: anything but read (and list) is more than the
//     collector needs;
//   - on the other kv form of a listed path that is denied: if that form can
//     be read, the kv version of the entry looks wrong (hint, by name);
//   - on one random path per mount that is not listed: if it can be read, the
//     policy reads more than the listed secrets.
//
// When every listed path is denied the answer is cannot_read, never ok.
func rights(ctx context.Context, conf *vault.Config, names []string, r checkReader) (verdict, why string, extra, unlisted []string, kvHint map[string]string) {
	form := func(mount, path string, kv int) string {
		if kv == 2 {
			return mount + "/data/" + path
		}
		return mount + "/" + path
	}
	var ask []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			ask = append(ask, p)
		}
	}
	listed := make([]string, 0, len(names))
	byPath := map[string]string{}
	other := map[string]string{} // listed path: the same entry in the other kv form
	probe := map[string]string{} // random path: its mount
	for _, n := range names {
		e := conf.Credentials[n]
		p := form(e.Mount, e.Path, e.KV)
		listed = append(listed, p)
		byPath[p] = n
		other[p] = form(e.Mount, e.Path, 3-e.KV)
		add(p)
	}
	for _, n := range names {
		e := conf.Credentials[n]
		add(other[form(e.Mount, e.Path, e.KV)])
		key := fmt.Sprintf("%s kv%d", e.Mount, e.KV)
		if !seen[key] {
			seen[key] = true
			p := form(e.Mount, randomName(), e.KV)
			probe[p] = e.Mount
			add(p)
		}
	}
	caps, err := r.Capabilities(ctx, ask)
	if err != nil {
		return "not_checked", err.Error(), nil, nil, nil
	}
	denied := 0
	for _, p := range listed {
		if slices.Contains(caps[p], "deny") {
			denied++
			if slices.Contains(caps[other[p]], "read") {
				if kvHint == nil {
					kvHint = map[string]string{}
				}
				kvHint[byPath[p]] = fmt.Sprintf("kv looks wrong: the path can be read as kv %d", 3-conf.Credentials[byPath[p]].KV)
			}
			continue // the read itself then fails
		}
		for _, c := range caps[p] {
			if c != "read" && c != "list" {
				extra = append(extra, fmt.Sprintf("%s: %s", byPath[p], c))
			}
		}
	}
	for p, m := range probe {
		if slices.Contains(caps[p], "read") {
			unlisted = append(unlisted, m)
		}
	}
	slices.Sort(extra)
	extra = slices.Compact(extra)
	slices.Sort(unlisted)
	unlisted = slices.Compact(unlisted)
	switch {
	case len(extra) > 0:
		verdict = "more_than_read"
	case len(unlisted) > 0:
		verdict = "reads_unlisted"
	case denied == len(listed) && denied > 0:
		verdict = "cannot_read"
	default:
		verdict = "ok"
	}
	return verdict, "", extra, unlisted, kvHint
}

// randomName is a path that no setup lists.
func randomName() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // never fails
	return "meiscope-check-" + hex.EncodeToString(b)
}

func printCheck(w io.Writer, res checkResult) {
	host := vaultOrigin(res.Vault.Address)
	if res.Vault.SignIn == "ok" {
		issuer := ""
		if res.Vault.Issuer != "" {
			issuer = " (issuer: " + res.Vault.Issuer + ")"
		}
		fmt.Fprintf(w, "vault %s: certificate ok%s, sign-in ok, token valid %s\n", host, issuer, time.Duration(res.Vault.TokenTTL)*time.Second)
		for _, h := range slices.Sorted(maps.Keys(res.Vault.Issuers)) {
			fmt.Fprintf(w, "certificate of %s: issuer %s\n", h, res.Vault.Issuers[h])
		}
		switch res.Rights {
		case "not_checked":
			if res.RightsError == vault.ErrNoRights.Error() {
				fmt.Fprintf(w, "rights not checked: %s\n", res.RightsError)
				break
			}
			fmt.Fprintf(w, "rights not checked (sys/capabilities-self): %s\n", res.RightsError)
		case "cannot_read":
			fmt.Fprintln(w, "WARNING: the sign-in may read none of the listed secrets")
		}
		if len(res.Extra) > 0 {
			fmt.Fprintf(w, "WARNING: the sign-in may do more than read: %s. Give the role a policy that only reads the listed secrets\n", strings.Join(res.Extra, ", "))
		}
		if len(res.Unlisted) > 0 {
			fmt.Fprintf(w, "WARNING: the sign-in may read secrets that are not listed, in mount %s. Give the role a policy that only reads the listed secrets\n", strings.Join(res.Unlisted, ", "))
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
		if n.Secret != "" {
			where = "secret " + n.Secret
		}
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
