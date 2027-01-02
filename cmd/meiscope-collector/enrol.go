package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/advice"
	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/cabundle"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/vault"
)

// envStateDir is where the enrolled identity is kept (identity.DefaultDir
// when unset).
const envStateDir = "MEISCOPE_STATE_DIR"

// envCollectorName is the collector's name, as approved in the portal request
// (contract 0.10.0: the core compares it with the request).
const envCollectorName = "MEISCOPE_COLLECTOR_NAME"

var collectorNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// stateDir returns the identity directory from the environment.
func stateDir(getenv func(string) string) string {
	if d := strings.TrimSpace(getenv(envStateDir)); d != "" {
		return filepath.Clean(d)
	}
	return identity.DefaultDir()
}

// userAgent is the User-Agent of every request to the core.
func userAgent() string { return "meiscope-collector/" + platform.Version }

// readToken returns the token from --token, or from --token-file (a path,
// or "-" for standard input), trimmed. The token is a credential: it is
// never printed or logged, nor shown when it is typed at a terminal. For a
// file it also returns the checked, still open tokenFile, so the caller can
// wipe that same file after a successful enrolment and must Close
// it. A file that group or others can read, that another user owns, or that
// is a symbolic link is refused.
func readToken(flagToken, file string, stdin io.Reader, stderr io.Writer) (token string, tf *tokenFile, err error) {
	switch {
	case flagToken != "" && file != "":
		return "", nil, errBothTokens
	case flagToken != "":
		return strings.TrimSpace(flagToken), nil, nil
	case file == "-":
		line, err := readValue(stdin, stderr, "enrolment code")
		if err != nil {
			return "", nil, fmt.Errorf("read the token from standard input: %w; the enrolment code was not used", err)
		}
		return strings.TrimSpace(line), nil, nil
	case file != "":
		f, err := openTokenFile(filepath.Clean(file))
		if err != nil {
			return "", nil, err
		}
		tok, err := f.read()
		if err != nil {
			_ = f.Close()
			return "", nil, err
		}
		return tok, f, nil
	}
	return "", nil, nil
}

var errBothTokens = errors.New("give the token with --token or --token-file, not both")

// buildPlatform is what this binary was built for.
func buildPlatform() enrol.Platform {
	return enrol.Platform{OS: runtime.GOOS, Arch: runtime.GOARCH, Package: packaged(platform.Package), Version: platform.Version}
}

// canEnrol reports whether the program was built as a package for the system it
// runs on. The core binds a code to both.
func canEnrol(p enrol.Platform) bool {
	switch p.Package {
	case "deb", "rpm", "container":
		return p.OS == "linux"
	case "msi":
		return p.OS == "windows"
	}
	return false
}

// enrolDeps are the enrol command's external dependencies (tests replace them).
type enrolDeps struct {
	stdin io.Reader
	creds credentialSource
	// platform reports the build's os, arch, package and version.
	platform func() enrol.Platform
	// caBundle is the Meiscope CA bundle built into the package.
	caBundle func() []byte
	// refuseTokenArg refuses --token.
	refuseTokenArg bool
	// ready, when set, says why the enrolment could not take effect afterwards. It
	// is called before anything else, so that no code is asked for or used in vain.
	ready func() error
	// finish, when set, is called after the identity is saved, its locks are
	// given back and the token file is wiped; it reports success and makes
	// the enrolment take effect. The installed build restarts the Windows
	// service and waits for it; other builds print how to start it.
	finish func(ctx context.Context, cfg platform.Config, saved *identity.Store, dir string, stdout, stderr io.Writer) error
}

func defaultEnrolDeps() enrolDeps {
	return enrolDeps{stdin: os.Stdin, creds: defaultCredentialSource, platform: buildPlatform, caBundle: cabundle.PEM, refuseTokenArg: installed, ready: enrolReady(), finish: enrolFinish()}
}

func enrolCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, deps enrolDeps) error {
	fs := flag.NewFlagSet("enrol", flag.ContinueOnError)
	fs.SetOutput(stderr)
	token := fs.String("token", "", "deprecated: use --token-file (arguments are visible to other users and kept in shell history)")
	tokenFileFlag := fs.String("token-file", "", `file holding the enrolment token, or "-" to read it from standard input`)
	coreFlag := fs.String("core-url", "", "the https URL of the core's collector endpoint (default: MEISCOPE_CORE_URL)")
	nameFlag := fs.String("name", "", "the collector's name as approved in the portal (default: "+envCollectorName+")")
	replace := fs.Bool("replace", false, "enrol again on a server that holds an identity: the old identity is put aside and put back if the enrolment fails (docs/install.md, Enrolling again)")
	caFlag := fs.String("ca-bundle", "", "PEM file of the CA to trust for enrolment instead of the Meiscope CA bundle built into the package (default: MEISCOPE_CA_BUNDLE, else the built-in bundle); only for a core that is not Meiscope's own service")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *token != "" && deps.refuseTokenArg {
		return errors.New("--token is not accepted here: Windows can keep each command line in its log, and the code with it. Ask for a new code and give it with --token-file - (it is asked for and not shown)")
	}
	switch {
	case *token != "" && *tokenFileFlag != "":
		return errBothTokens
	case *token == "" && *tokenFileFlag == "":
		return errors.New("a token is required: --token-file PATH, or --token-file - to read it from standard input")
	}
	if deps.ready != nil {
		if err := deps.ready(); err != nil {
			return fmt.Errorf("%w The enrolment code was not used", fullStop(err))
		}
	}
	name := strings.TrimSpace(*nameFlag)
	if name == "" {
		name = strings.TrimSpace(getenv(envCollectorName))
	}
	if !collectorNameRE.MatchString(name) {
		return fmt.Errorf("the collector name is required (--name or %s) and must be the name approved in the portal: lower-case letters, digits and hyphens, starting with a letter or digit, at most 63 characters", envCollectorName)
	}
	plat := deps.platform()
	if !canEnrol(plat) {
		return errors.New("this binary was not built as a Meiscope package (deb, rpm or container), so the core cannot match it to an approved request: install the package from the release page")
	}
	cfg, err := enrolConfig(getenv, strings.TrimSpace(*coreFlag))
	if err != nil {
		return err
	}
	if deps.finish != nil { // the service must start with these settings, and answer
		if err := checkSettings(getenv); err != nil {
			return err
		}
		if _, err := healthTarget(cfg.HealthAddr); err != nil {
			return err
		}
	}
	dir := stateDir(getenv)
	var data []string
	if *replace {
		if data, err = accountData(getenv, dir); err != nil {
			return err
		}
	} else if err := notEnrolled(dir); err != nil {
		return err
	}

	// First contact: the core's server certificate is verified against one
	// CA bundle and nothing else; the system roots are not trusted and no
	// bundle is refused before any request. The bundle is
	// --ca-bundle, else MEISCOPE_CA_BUNDLE, else the Meiscope CA bundle built
	// into the package; a file replaces the built-in bundle, it is never
	// added to it. Every later call trusts only the CA bundle pinned at
	// enrolment.
	ecfg := egress.LoadConfig(getenv)
	trust, err := enrolTrust(strings.TrimSpace(*caFlag), ecfg.CABundle, deps.caBundle)
	if err != nil {
		return err
	}
	trust.print(stdout, stderr)
	ecfg.CABundle = "" // the bundle chosen above, as bytes
	creds, err := deps.creds(getenv)
	if err != nil {
		return err
	}
	tr, err := egress.Transport(ecfg, creds, egress.Options{PinnedOnly: true, PinnedPEM: trust.pem})
	if err != nil {
		return err
	}
	cl, err := enrol.New(cfg.CoreURL, egress.Client(egress.Redacted(tr, tr), time.Minute), userAgent())
	if err != nil {
		return err
	}
	// Everything that can be checked without the code is. It is asked for now, and
	// not later: the state directory is not kept from others while somebody types.
	tok, tf, err := readToken(*token, *tokenFileFlag, deps.stdin, stderr)
	if err != nil {
		return err
	}
	if tf != nil {
		defer func() { _ = tf.Close() }()
	}
	if tok == "" {
		return errors.New("the enrolment code is empty: give it with --token-file PATH, or with --token-file - to type it")
	}
	if *token != "" {
		fmt.Fprintln(stderr, "warning: --token is deprecated and will be removed: command-line arguments are visible to other users of this host and are kept in shell history; use --token-file PATH or --token-file - (standard input) instead")
	}
	// Last of the local checks, because it may create the state directory, and
	// before the code is spent: afterwards the core lists the collector as
	// enrolled. From here until the identity is written no other process uses
	// the directory.
	held, err := identity.Reserve(dir, ownEntries(getenv, dir, *caFlag, *tokenFileFlag)...)
	if err != nil {
		return err
	}
	defer func() { _ = held.Release() }()
	// A replacement that a power loss cut off is ended first, either way.
	if _, err := held.Recover(); err != nil {
		return fmt.Errorf("%w The enrolment code was not used", fullStop(err))
	}
	// Another enrol may have ended while this one waited.
	var old oldIdentity
	if *replace {
		if old, err = readOld(dir); err != nil {
			return err
		}
	} else if err := notEnrolled(dir); err != nil {
		return err
	}
	key, err := identity.NewKey()
	if err != nil {
		return err
	}
	csr, err := identity.CSR(key)
	if err != nil {
		return err
	}
	cred, err := cl.Enrol(ctx, tok, name, plat, csr)
	if err != nil {
		var answered *enrol.Error
		if !errors.As(err, &answered) && !errors.Is(err, enrol.ErrTokenRefused) && !errors.Is(err, enrol.ErrEnrolmentRefused) && !errors.Is(err, enrol.ErrNameTaken) {
			// No answer: the core may or may not have used the code.
			return fmt.Errorf("%w\nno answer came back from the core, so it is not known whether the code was used: try again with the same code. If it is then refused as already used, the core did enrol this collector and its answer was lost: ask your Meiscope admin for a re-register request for this collector%s", err, unchanged(old.enrolled))
		}
		return err
	}
	var s *identity.Store
	if old.enrolled {
		s, err = replaceIdentity(held, cfg.CoreURL, key, cred, old, data, dir, stdout, stderr)
	} else if s, err = held.Save(cfg.CoreURL, key, cred); err != nil {
		err = fmt.Errorf("the core issued a certificate, but it could not be kept. The code is used and the core now lists this collector as enrolled, so a new code for the same request cannot be issued: ask your Meiscope admin for a re-register request for this collector and enrol with its code: %w", err)
	}
	if err != nil {
		return err
	}
	// Before the finish, so that the finish can restart the service without a lock the
	// service also takes standing in the way. Release may be called again (the deferred
	// call above is a no-op then).
	if err := afterSave(held.Release, tf, stderr); err != nil {
		return err
	}
	if deps.finish != nil {
		return deps.finish(ctx, cfg, s, dir, stdout, stderr)
	}
	printEnrolled(stdout, s, dir)
	// A collector that was started before it was enrolled reads the identity
	// only when it starts.
	fmt.Fprintf(stdout, "start the collector, or restart it if it is already running: %s\n", advice.Restart(runtime.GOOS))
	return nil
}

// unchanged is the end of a sentence for an enrol --replace that changed nothing.
func unchanged(enrolled bool) string {
	if enrolled {
		return ". The identity of this collector was not changed"
	}
	return ""
}

// afterSave gives the locks of the state directory back and wipes the token file, if
// there is one, whatever happens to the locks: the code is used.
func afterSave(release func() error, tf *tokenFile, stderr io.Writer) error {
	err := release()
	if tf != nil {
		if werr := tf.wipe(); werr != nil {
			fmt.Fprintf(stderr, "warning: could not wipe the token file %s (%v); the code is used, but delete the file\n", tf.path, werr)
		}
	}
	if err != nil {
		return fmt.Errorf("%w %s Then %s", fullStop(fmt.Errorf("the lock of the state directory could not be given back: %w", err)), enrolWorked, advice.Restart(runtime.GOOS))
	}
	return nil
}

// printEnrolled reports the new identity to the reader.
func printEnrolled(stdout io.Writer, s *identity.Store, dir string) {
	fmt.Fprintf(stdout, "enrolled as collector %s\ncertificate valid until %s (renewed automatically from %s)\nidentity kept in %s\n",
		s.CollectorID(), s.NotAfter().UTC().Format(time.RFC3339), s.RenewAt().UTC().Format(time.RFC3339), dir)
}

// enrolConfig is platform.LoadConfig with the core of --core-url, if it is given.
// A setting with another core is refused before the code is used: the service
// would not start with it.
func enrolConfig(getenv func(string) string, coreURL string) (platform.Config, error) {
	if coreURL == "" {
		cfg, err := platform.LoadConfig(getenv)
		if err == nil && cfg.CoreURL == "" {
			err = errors.New("MEISCOPE_CORE_URL is not set: the https URL of the core's collector endpoint; set it or use --core-url")
		}
		return cfg, err
	}
	if set := getenv("MEISCOPE_CORE_URL"); set != "" && !sameURL(set, coreURL) {
		return platform.Config{}, errors.New("--core-url and the setting MEISCOPE_CORE_URL name different cores, and the collector would not start afterwards: correct or remove the setting")
	}
	cfg, err := platform.LoadConfig(func(name string) string {
		if name == "MEISCOPE_CORE_URL" {
			return coreURL
		}
		return getenv(name)
	})
	if err != nil {
		if why, ok := strings.CutPrefix(err.Error(), "MEISCOPE_CORE_URL: "); ok {
			err = errors.New("--core-url: " + why)
		}
	}
	return cfg, err
}

// notEnrolled refuses a state directory that holds an identity.
func notEnrolled(dir string) error {
	enrolled, err := identity.Exists(dir)
	if err != nil || !enrolled {
		return err
	}
	if s, lerr := identity.Load(dir); lerr == nil {
		return fmt.Errorf("already enrolled as collector %s in %s; %s. To enrol it again with a new code, use enrol --replace", s.CollectorID(), dir, advice.Restart(runtime.GOOS))
	}
	return fmt.Errorf("%s already holds an identity; to enrol again, stop the collector and use enrol --replace", dir)
}

// ownEntries names what the state directory dir may hold before enrolment
// besides an identity: the files the collector keeps there by default, its
// locks, a buffer's, and whatever a setting or one of the given paths puts into
// it.
func ownEntries(getenv func(string) string, dir string, paths ...string) []string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	names := append([]string{scopeVersionsFile, ctStateFile, vault.FileName, enrol.RenewalReserveFile, credential.DefaultFile, credential.DefaultKeyFile}, statedir.LockFiles()...)
	names = append(names, buffer.Files()...)
	for _, v := range []string{
		envScopeState, envScopeFile, "MEISCOPE_CT_STATE_FILE", "MEISCOPE_BUFFER_DIR", "MEISCOPE_ADAPTER_STATE_FILE",
		"MEISCOPE_RECEIVER_DIR", envCredentialFile, envCredentialKey, envCABundle,
	} {
		paths = append(paths, strings.TrimSpace(getenv(v)))
	}
	for _, p := range paths {
		if first, in := entryIn(dir, p); in && first != "" {
			names = append(names, first)
		}
	}
	return names
}

// entryIn returns the entry of dir that p is or is in, "" for dir itself, and
// whether p is dir or in it.
func entryIn(dir, p string) (string, bool) {
	if p == "" {
		return "", false
	}
	d, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(d, abs)
	if err != nil {
		return "", false
	}
	if rel == "." {
		return "", true
	}
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	return first, first != ".."
}

// trustSource is the one CA bundle the first contact trusts.
type trustSource struct {
	from  string // "--ca-bundle", envCABundle or "built-in"
	path  string // the file, for --ca-bundle and envCABundle
	pem   []byte
	certs []*x509.Certificate
}

// envCABundle names a CA file that replaces the built-in bundle at enrol.
const envCABundle = "MEISCOPE_CA_BUNDLE"

// enrolTrust picks the bundle (--ca-bundle, else MEISCOPE_CA_BUNDLE, else
// the built-in bundle) and applies cabundle.Check to it, whatever its
// source: CA certificates only, no private key, no leaf.
func enrolTrust(flagPath, envPath string, builtIn func() []byte) (trustSource, error) {
	t := trustSource{from: "built-in"}
	switch {
	case flagPath != "":
		t.from, t.path = "--ca-bundle", flagPath
	case envPath != "":
		t.from, t.path = envCABundle, envPath
	}
	if t.path != "" {
		b, _, err := statedir.ReadFile(t.path, statedir.MaxFile)
		if err != nil {
			return t, fmt.Errorf("%s: %w", t.from, err)
		}
		t.pem = b
	} else {
		t.pem = builtIn()
		if len(t.pem) == 0 {
			return t, egress.ErrNoPinnedCA
		}
	}
	certs, err := cabundle.Parse(t.pem)
	if err != nil {
		if t.path != "" {
			return t, fmt.Errorf("%s %s: %w", t.from, t.path, err)
		}
		return t, fmt.Errorf("the built-in Meiscope CA bundle: %w", err)
	}
	t.certs = certs
	return t, nil
}

// print says which bundle enrol trusts and its fingerprints, so a leftover
// MEISCOPE_CA_BUNDLE (the v0.3 install steps set one) is visible.
func (t trustSource) print(stdout, stderr io.Writer) {
	switch t.from {
	case "built-in":
		fmt.Fprintf(stdout, "trusting the Meiscope CA bundle built into this package (sha256 %s)\n", cabundle.SHA256(t.pem))
	default:
		fmt.Fprintf(stdout, "trusting the CA bundle from %s %s (sha256 %s), not the built-in Meiscope CA bundle\n", t.from, t.path, cabundle.SHA256(t.pem))
	}
	for _, c := range t.certs {
		fmt.Fprintf(stdout, "  CA %s, certificate sha256 %s\n", c.Subject, cabundle.SHA256(c.Raw))
	}
	if t.from == envCABundle {
		fmt.Fprintf(stderr, "note: %s replaces the Meiscope CA bundle built into the package. For Meiscope's service, unset it (the v0.3 install steps set it); keep it only for another core.\n", envCABundle)
	}
}
