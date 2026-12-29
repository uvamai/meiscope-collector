package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	_ "github.com/uvamai/meiscope-collector/internal/adapter/azure" // registers the Azure, Entra ID and Defender adapters
	"github.com/uvamai/meiscope-collector/internal/adapter/osquery" // registers the osquery adapter
	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// DefaultBufferKeyRef is the credential reference of the buffer key (32
// bytes, base64) when MEISCOPE_BUFFER_KEY_REF is not set.
const DefaultBufferKeyRef = credential.RefBufferKey

// adapterDeps are the injectable parts of the adapter command.
type adapterDeps struct {
	clk      clock.Clock
	creds    credentialSource
	envProxy func(*http.Request) (*url.URL, error) // nil: HTTPS_PROXY from the process environment
}

func defaultAdapterDeps() adapterDeps {
	return adapterDeps{
		clk:   clock.System{},
		creds: defaultCredentialSource,
	}
}

const adapterUsage = `Usage: meiscope-collector adapter <list | run> [flags]

  list                         list the registered adapters
  pack [--format osquery|fleet] [--query NAME] [--max-file-bytes N] [--max-files N]
                               print the osquery pack for the keystore limits (defaults 10 MiB and
                               1000 files per run; hard ceilings 100 MiB and 10000)
  run --config FILE [--every D] [NAME...]
                               run the adapter instances in FILE (a JSON array of
                               {"name","adapter","settings","credentials"}), once or
                               every D; observations go to the core through the
                               local buffer (MEISCOPE_BUFFER_DIR), or to stdout
                               without MEISCOPE_CORE_URL (docs/adapters.md)
`

func adapterCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, deps adapterDeps) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, adapterUsage)
		return errors.New("missing adapter subcommand")
	}
	switch args[0] {
	case "list":
		for _, n := range adapter.Names() {
			f, _ := adapter.Lookup(n)
			d := f(adapter.Env{}).Describe()
			fmt.Fprintf(stdout, "%s\t%s\n", d.Name, d.Summary)
			for _, s := range d.Settings {
				fmt.Fprintf(stdout, "\tsetting: %s\n", s)
			}
			for _, c := range d.Credentials {
				fmt.Fprintf(stdout, "\tcredential: %s\n", c)
			}
		}
		return nil
	case "run":
		return adapterRunCmd(ctx, args[1:], stdout, stderr, getenv, deps)
	case "pack":
		return adapterPackCmd(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, adapterUsage)
		return nil
	default:
		fmt.Fprint(stderr, adapterUsage)
		return fmt.Errorf("unknown adapter subcommand %q", args[0])
	}
}

func adapterPackCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("adapter pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "osquery", "osquery (pack file) or fleet (saved queries for fleetctl apply)")
	only := fs.String("query", "", "print only the SQL of this pack query")
	list := fs.Bool("list", false, "print the name and platform of every pack query, one per line")
	extra := fs.String("windows-extra-roots", "", "comma-separated Windows folders searched in addition to the default application folders (at most 10)")
	l := osquery.DefaultLimits()
	fs.Int64Var(&l.MaxFileBytes, "max-file-bytes", l.MaxFileBytes, "keystore files above this size are not hashed (ceiling 104857600)")
	fs.IntVar(&l.MaxFiles, "max-files", l.MaxFiles, "at most this many keystore files per run (ceiling 10000)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	for _, r := range strings.Split(*extra, ",") {
		if r = strings.TrimSpace(r); r != "" {
			l.ExtraWindowsRoots = append(l.ExtraWindowsRoots, r)
		}
	}
	if *list {
		qs, err := osquery.Pack(l)
		if err != nil {
			return err
		}
		for _, q := range qs {
			fmt.Fprintf(stdout, "%s\t%s\n", q.Name, q.Platform)
		}
		return nil
	}
	if *only != "" {
		qs, err := osquery.Pack(l)
		if err != nil {
			return err
		}
		for _, q := range qs {
			if q.Name == *only {
				fmt.Fprintln(stdout, q.SQL)
				return nil
			}
		}
		return fmt.Errorf("no pack query named %q", *only)
	}
	var b []byte
	var err error
	switch *format {
	case "osquery":
		b, err = osquery.PackConf(l)
	case "fleet":
		b, err = osquery.FleetYAML(l)
	default:
		return fmt.Errorf("unknown format %q", *format)
	}
	if err != nil {
		return err
	}
	_, err = stdout.Write(b)
	return err
}

// configError is a mistake in the file with the adapter instances. number is the
// place of the instance in it, from 1, or 0 for the whole file.
type configError struct {
	number int
	err    error
}

func (e *configError) Error() string { return e.err.Error() }
func (e *configError) Unwrap() error { return e.err }

// NoName is for errorText.
func (e *configError) NoName() string {
	if e.number == 0 {
		return "the file with the adapter instances cannot be used"
	}
	return fmt.Sprintf("instance %d in the file with the adapter instances cannot be used", e.number)
}

func loadAdapterConfigs(path string, names []string) ([]adapter.Config, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, &configError{0, err}
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(b, &raws); err != nil {
		return nil, &configError{0, fmt.Errorf("%s: want a JSON array of adapter configurations: %w", path, err)}
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []adapter.Config
	seen := map[string]bool{}
	for i, r := range raws {
		c, err := adapter.ParseConfig(r)
		if err != nil {
			return nil, &configError{i + 1, fmt.Errorf("%s: instance %d: %w", path, i+1, err)}
		}
		if seen[c.Name] {
			return nil, &configError{i + 1, fmt.Errorf("%s: instance %d: duplicate instance name %q", path, i+1, c.Name)}
		}
		seen[c.Name] = true
		c.Number = i + 1
		// Configuration is validated when it is loaded: limits above the hard
		// ceilings and other bad settings stop the run here with a clear error.
		if f, ok := adapter.Lookup(c.Adapter); ok {
			if err := f(adapter.Env{}).Validate(c); err != nil {
				return nil, &configError{i + 1, fmt.Errorf("%s: instance %d (%s): %w", path, i+1, c.Name, err)}
			}
		}
		if len(want) == 0 || want[c.Name] {
			out = append(out, c)
			delete(want, c.Name)
		}
	}
	for n := range want {
		return nil, tell("the file with the adapter instances has none with a name that was asked for", fmt.Errorf("%s: no adapter instance named %q", path, n))
	}
	return out, nil
}

// knownAdapter is name, or "unknown" for what somebody typed instead of one.
func knownAdapter(name string) string {
	if _, ok := adapter.Lookup(name); !ok {
		return "unknown"
	}
	return name
}

// coreSwitch is what this process knows of the core's switch for store and
// file observations, from its answers. It logs each change once.
type coreSwitch struct {
	off bool
	log *slog.Logger
}

func (c *coreSwitch) set(off bool) {
	switch {
	case off && !c.off:
		c.log.Warn("the core has store and file observations switched off (" + submit.LocalStoreDisabled + "): with MEISCOPE_BUFFER_DIR the rejected ones are kept there, all others are read again from their source; they are sent once its switch is on; everything else is sent as usual")
	case !off && c.off:
		c.log.Info("the core no longer has store and file observations switched off: the ones kept for it are sent")
	}
	c.off = off
}

// directSink submits straight to the core (no buffer configured).
type directSink struct {
	mode submitMode
	sub  *submit.Client
	sw   *coreSwitch
	log  *slog.Logger
}

// Enqueue submits obs. When the core has store and file observations
// switched off it returns submit.ErrWithheld, so that the adapter's cursor
// stays; while that is known, each call offers the core one of them, and the
// rest only once the core takes that one.
func (d directSink) Enqueue(ctx context.Context, obs []submit.Observation) error {
	obs, lost, err := d.mode.apply(ctx, obs, d.log)
	if err != nil {
		return err
	}
	obs = append(d.mode.held(), obs...)
	first, rest := obs, []submit.Observation(nil)
	if local, others := submit.SplitLocalStore(obs); d.sw.off && len(local) > 0 {
		others = append(others, local[0])
		first, rest = others, local[1:]
	}
	for _, part := range [][]submit.Observation{first, rest} {
		if len(part) == 0 {
			continue
		}
		res, err := d.sub.Submit(ctx, part)
		if err != nil {
			return err
		}
		d.mode.noteResult(part, res)
		withheld := res.Withheld()
		d.log.Info("adapter observations submitted", "observations", len(part), "accepted", res.Accepted, "duplicates", res.Duplicates,
			"rejected", len(res.Rejected)-withheld, "withheld", withheld, "rejected_reasons", res.Reasons)
		if withheld > 0 {
			d.sw.set(true)
			return submit.ErrWithheld
		}
	}
	if local, _ := submit.SplitLocalStore(obs); len(local) > 0 {
		d.sw.set(false)
	}
	lost()
	return nil
}

// stdoutSink collects a dry run's observations.
type stdoutSink struct{ obs []submit.Observation }

// Enqueue refuses a result that carries private-key material, as the buffer
// and the submit client do, so that adapter run fails for that instance and
// keeps nothing of it to print.
func (s *stdoutSink) Enqueue(_ context.Context, obs []submit.Observation) error {
	if err := submit.CheckObservations(obs); err != nil {
		return err
	}
	s.obs = append(s.obs, obs...)
	return nil
}

// cursorsRestartMessage is logged when the cursors are of another mode or key.
const cursorsRestartMessage = "the privacy mode or the hostname key was changed: every adapter instance is read again from the beginning"

func adapterRunCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, deps adapterDeps) (err error) {
	fs := flag.NewFlagSet("adapter run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "JSON file with the adapter instances (required)")
	every := fs.Duration("every", 0, "repeat at this interval (e.g. 24h) until stopped; 0 runs once")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return plain("--config is required")
	}
	cfg, err := platform.LoadConfig(getenv)
	if err != nil {
		return err
	}
	log, shown, err := newLog(stderr, cfg, getenv)
	if err != nil {
		return err
	}
	defer func() { shown.lastError(&err) }()
	instances, err := loadAdapterConfigs(*cfgPath, fs.Args())
	if err != nil {
		return err
	}
	policy, held, release, err := holdMode(ctx, getenv)
	if err != nil {
		return err
	}
	defer release()
	shown.set(policy)
	creds, err := deps.creds(getenv)
	if err != nil {
		return err
	}
	ecfg := egress.LoadConfig(getenv)
	tr, err := egress.Transport(ecfg, creds, egress.Options{EnvProxy: deps.envProxy})
	if err != nil {
		return err
	}
	hc := egress.Client(egress.Redacted(tr, tr), 2*time.Minute)
	feats, err := adapter.LoadFeatures(getenv)
	if err != nil {
		return err
	}
	if !feats.LocalStoreV1 {
		log.Warn(adapter.EnvLocalStoreV1 + " is off: store and file observations (osquery) are counted and logged but not sent; " + adapter.LocalStoreAdvice)
	}
	env := adapter.Env{HTTP: hc, Creds: creds, Clock: deps.clk, Log: log, Features: feats}

	mode := inMode(policy)
	var sm submitMode = mode
	var dm *dataMode
	var sub *submit.Client
	var buf *buffer.Buffer
	var store *identity.Store // the identity the core client presents; nil: none
	stateFile := getenv("MEISCOPE_ADAPTER_STATE_FILE")
	if cfg.CoreURL != "" {
		// hc is the adapters' client: system roots plus MEISCOPE_CA_BUNDLE,
		// for the customer's own APIs. On an enrolled host the core gets
		// its own client instead: mTLS, pinned CA only (as run does). With
		// no identity a release build stops here; a development build
		// submits with hc.
		var coreHC *http.Client
		coreHC, store, err = enrolledCoreClient(held, getenv, cfg.CoreURL, tr, creds, 2*time.Minute)
		if err != nil {
			return err
		}
		if coreHC == nil {
			coreHC = hc
			log.Warn(unenrolledWarning, "state_directory", stateDir(getenv), "trusts", "the system roots and MEISCOPE_CA_BUNDLE")
		}
		dm = newDataMode(mode, deps.clk, log, true, stopFilePath(getenv))
		dm.loadStop()
		sm = dm
		sub, err = submit.New(cfg.CoreURL, coreHC, dm, submit.WithClock(deps.clk), submit.WithUserAgent("meiscope-collector/"+platform.Version), submit.WithLogger(log),
			submit.WithDataMode(dm.header), submit.WithDataModeAnswer(dm.note))
		if err != nil {
			return err
		}
	} else {
		log.Warn("MEISCOPE_CORE_URL is not set: observations are written to stdout and adapter cursors are not saved")
		stateFile = ""
	}
	loadCursors := func() (*adapter.CursorStore, error) {
		c, err := adapter.LoadCursors(stateFile, policy.Epoch())
		if err == nil && c.Changed() {
			log.Warn(cursorsRestartMessage)
		}
		return c, err
	}
	if sub != nil {
		if dir := getenv("MEISCOPE_BUFFER_DIR"); dir != "" {
			if buf, err = openBuffer(ctx, getenv, creds, buffer.Options{
				Dir: dir, Policy: policy, Owner: bufferOwner(store), Clock: deps.clk, Log: log,
				BeforeDiscard: func() error {
					c, err := loadCursors()
					if err != nil {
						return err
					}
					return c.Reset()
				},
			}); err != nil {
				return err
			}
			// Only with a buffer are observations kept while the core is being
			// checked: the 72-hours message is true only here.
			dm.bufferOpen = true
			defer func() { _ = buf.Close() }()
		} else {
			log.Warn("MEISCOPE_BUFFER_DIR is not set: observations are not buffered while the core is unreachable")
		}
	}
	// Only now that nobody else has the buffer: a run that ends before that saves
	// cursors that count.
	cursors, err := loadCursors()
	if err != nil {
		return err
	}
	// Observations held by an earlier run: the core had them switched off.
	sw := &coreSwitch{off: buf != nil && buf.Held() > 0, log: log}
	for {
		reloadExpired(store, deps.clk, log)
		if sub != nil {
			// Ask the core for its mode at the start of every cycle, as the
			// owned-domains request does; the answer is read through the gate.
			// Without it a clear collector that started on a bad answer (the
			// core down, unknown or metadata_only) never learns the core is
			// full again.
			_, _ = sub.OwnedDomains(ctx)
		}
		err := adapterCycle(ctx, env, instances, cursors, sm, sub, buf, sw, stdout, log)
		if refusedByCore(err) {
			if *every != 0 && renewedSince(store, log) {
				continue // the same cycle again, with the renewed certificate
			}
			// This process cannot share the service's state: it stops at the
			// core's first 401, also with --every, unless the service renewed
			// the certificate since it started.
			kept := "the observations of this run were not sent"
			if buf != nil {
				kept = "the observations stay in the buffer (MEISCOPE_BUFFER_DIR) and are sent by a later run once the core accepts the collector"
			}
			return standaloneRefused(err, kept)
		}
		if *every == 0 {
			return err
		}
		if err != nil {
			log.Error("adapter cycle failed; retrying next cycle", "error", err)
		}
		if err := deps.clk.Sleep(ctx, *every); err != nil {
			return nil // stopped by a signal
		}
	}
}

// refusedByCore reports whether err holds the core's HTTP 401: the core does
// not accept the certificate this process presents.
func refusedByCore(err error) bool {
	var pe *submit.PermanentError
	return errors.As(err, &pe) && pe.Status == http.StatusUnauthorized
}

// standaloneRefused is the error adapter run and ct-poll stop with when the
// core refuses them; kept says what became of the observations. A command
// run once reads the identity only when it starts, so the cause may also be a
// renewal by the service since then (with --every see renewedSince).
func standaloneRefused(err error, kept string) error {
	return tell("the core refused this collector's certificate (HTTP 401): it was revoked or retired in the portal, or the service renewed the certificate after this command started (run the command again to use the renewed one); nothing more is sent",
		fmt.Errorf("the core refused this collector's certificate (HTTP 401): it was revoked or retired in the portal, or the service renewed the certificate after this command started (run the command again to use the renewed one); nothing more is sent and %s: %w", kept, err))
}

// bufferKeyRef is the name of the buffer key in the credential source.
func bufferKeyRef(getenv func(string) string) string {
	if ref := getenv(envBufferKeyRef); ref != "" {
		return ref
	}
	return DefaultBufferKeyRef
}

// bufferKey decodes s, if it has the form of a buffer key.
func bufferKey(s credential.Secret) (key []byte, ok bool) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Reveal()))
	return key, err == nil && len(key) == buffer.KeySize
}

// notTheBufferKey refuses to remove the value v of name when it is the key of
// the local buffer, or may be: a command started with sudo does not see the
// service's settings, and with them the name of the key. Every buffer key has a
// form that hardly any other credential has.
func notTheBufferKey(getenv func(string) string, name string, v credential.Secret) error {
	if name == bufferKeyRef(getenv) {
		return fmt.Errorf("credential %s: %w", name, credential.ErrReserved)
	}
	if _, ok := bufferKey(v); !ok || getenv(envBufferKeyRef) != "" {
		return nil
	}
	return fmt.Errorf("the value of %s has the form of the key for the local buffer, and without that key data that waits on this host is lost; nothing was changed. Run the command with %s set as in the settings of the service, or to %s if the service does not set it", name, envBufferKeyRef, DefaultBufferKeyRef)
}

// bufferOwner names the collector whose observations wait in a buffer. Another one
// that uses the same directory by mistake has cursors of its own, so it must
// neither send nor drop them. It is empty without an identity.
func bufferOwner(store *identity.Store) string {
	if store == nil {
		return ""
	}
	return plainURL(store.CoreURL()) + "\n" + store.CollectorID()
}

// openBuffer opens the buffer of o with the key that the credentials have for it.
func openBuffer(ctx context.Context, getenv func(string) string, creds credential.Source, o buffer.Options) (*buffer.Buffer, error) {
	ref := bufferKeyRef(getenv)
	s, err := credential.Own(ctx, creds, ref)
	if err != nil {
		return nil, fmt.Errorf("buffer key (credential %s): %w", ref, err)
	}
	key, ok := bufferKey(s)
	if !ok {
		return nil, fmt.Errorf("buffer key (credential %s): want %d bytes, base64-encoded", ref, buffer.KeySize)
	}
	o.Key = credential.NewSecret(string(key))
	return buffer.Open(o)
}

// adapterCycle runs every instance once, then flushes the buffer. One
// instance failing does not stop the others. Observations the core had
// switched off are offered to it first, so that the instances can go on in the
// same cycle once it takes them.
func adapterCycle(ctx context.Context, env adapter.Env, instances []adapter.Config, cursors *adapter.CursorStore, mode submitMode, sub *submit.Client, buf *buffer.Buffer, sw *coreSwitch, stdout io.Writer, log *slog.Logger) error {
	if !mode.collectingAllowed() {
		// The core's answer (metadata_only for a clear collector, or a stop on
		// file) does not allow reading the adapters this cycle. The mode is
		// asked again at the start of the next cycle.
		return errModeMetadataOnly
	}
	var sink adapter.Sink
	dry := &stdoutSink{}
	switch {
	case buf != nil:
		sink = buf
	case sub != nil:
		sink = directSink{mode: mode, sub: sub, sw: sw, log: log}
	default:
		sink = dry
	}
	var errs []error
	var released buffer.FlushResult
	var releaseErr error
	if buf != nil && buf.Held() > 0 {
		if released, releaseErr = buf.Release(ctx, sub, submit.MaxBatch); releaseErr != nil {
			errs = append(errs, releaseErr)
		}
		sw.set(buf.Held() > 0)
	}
	totals := map[string]int{}
	for _, inst := range instances {
		rr, err := adapter.RunOnce(ctx, env, inst, cursors, sink)
		if err != nil {
			errs = append(errs, err)
			log.Error("adapter run failed", "instance", inst.Name, "instance_number", inst.Number, "adapter", knownAdapter(inst.Adapter), "error", err)
			if refusedByCore(err) {
				return errors.Join(errs...) // no other instance submits to a core that refuses this collector
			}
			continue
		}
		log.Info("adapter run", "instance", inst.Name, "instance_number", inst.Number, "adapter", inst.Adapter, "observations", rr.Observations, "withheld", rr.Withheld,
			"skipped_oversize", rr.Stats["skipped_oversize"], "skipped_excluded", rr.Stats["skipped_excluded"],
			"skipped_limit", rr.Stats["skipped_limit"], "skipped_feature_disabled", rr.Stats["skipped_feature_disabled"])
		for _, k := range []string{"skipped_oversize", "skipped_excluded", "skipped_limit", "skipped_feature_disabled"} {
			totals[k] += rr.Stats[k]
		}
		totals["withheld"] += rr.Withheld
	}
	// Heartbeat fields until the core's heartbeat endpoint exists.
	log.Info("adapter run totals", "skipped_oversize", totals["skipped_oversize"], "skipped_excluded", totals["skipped_excluded"],
		"skipped_limit", totals["skipped_limit"], "skipped_feature_disabled", totals["skipped_feature_disabled"],
		"withheld", totals["withheld"])
	if buf != nil {
		var res buffer.FlushResult
		if !refusedByCore(releaseErr) { // after a 401 nothing more is sent in this cycle
			var err error
			if res, err = buf.Flush(ctx, sub, submit.MaxBatch); err != nil {
				errs = append(errs, err)
			}
			sw.set(buf.Held() > 0)
		}
		res.Add(released)
		// Heartbeat fields until the core's heartbeat endpoint exists.
		log.Info("collector heartbeat", "buffer_depth", buf.Depth(), "buffer_held", buf.Held(), "buffer_expired", buf.Expired(), "sent", res.Sent, "accepted", res.Accepted, "duplicates", res.Duplicates, "rejected", res.Rejected, "rejected_reasons", res.Reasons)
	}
	if sub == nil && len(dry.obs) > 0 {
		if err := writeDryRun(ctx, stdout, mode, dry.obs, "  ", log); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
