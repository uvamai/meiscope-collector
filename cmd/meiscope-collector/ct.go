package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// ctDeps are the injectable parts of the CT commands (tests replace them).
type ctDeps struct {
	rt    http.RoundTripper // base transport to public CT services; nil = ctTransport
	core  *http.Client      // client for the core; nil = default
	clk   clock.Clock
	creds credentialSource
}

func defaultCTDeps() ctDeps {
	return ctDeps{
		clk:   clock.System{},
		creds: defaultCredentialSource,
	}
}

func ctPollCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, deps ctDeps) (err error) {
	fs := flag.NewFlagSet("ct-poll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	every := fs.Duration("every", 0, "repeat the poll at this interval (e.g. 1h) until stopped; 0 polls once")
	out := fs.String("out", "", "without MEISCOPE_CORE_URL: write the observation batch to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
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
	ctCfg, err := ct.LoadConfig(getenv)
	if err != nil {
		return err
	}
	if cfg.CoreURL == "" && len(ctCfg.Domains) == 0 {
		return plain("no owned domains: set MEISCOPE_CORE_URL to read them from the core, or MEISCOPE_CT_DOMAINS for a dry run")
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
	if deps.rt, err = ctTransport(getenv, deps, creds); err != nil {
		return err
	}
	poller, st, err := ctSetup(ctCfg, deps, creds, log)
	if err != nil {
		return err
	}
	mode := inMode(policy)
	var sm submitMode = mode
	var sub *submit.Client
	var store *identity.Store // the identity the core client presents; nil: none
	if cfg.CoreURL != "" {
		// On an enrolled host the core is reached as run reaches it: mTLS,
		// pinned CA only. The CT services keep their own transport. With no
		// identity a release build stops here; a development build submits
		// with deps.core.
		var coreHC *http.Client
		coreHC, store, err = enrolledCoreClient(held, getenv, cfg.CoreURL, nil, creds, time.Minute)
		if err != nil {
			return err
		}
		if coreHC == nil {
			coreHC = deps.core
			log.Warn(unenrolledWarning, "state_directory", stateDir(getenv), "trusts", "the system roots")
		}
		dm := newDataMode(mode, deps.clk, log, true, stopFilePath(getenv))
		dm.loadStop()
		sm = dm
		sub, err = submit.New(cfg.CoreURL, coreHC, dm, submit.WithClock(deps.clk), submit.WithUserAgent(ctCfg.UserAgent()), submit.WithLogger(log),
			submit.WithDataMode(dm.header), submit.WithDataModeAnswer(dm.note))
		if err != nil {
			return err
		}
		if len(ctCfg.Domains) > 0 {
			log.Warn("MEISCOPE_CT_DOMAINS is ignored: the owned domains come from the core")
		}
	} else {
		log.Warn("MEISCOPE_CORE_URL is not set: observations are written out, not submitted, and CT progress is not saved")
	}
	poll := func(ctx context.Context) error {
		return pollOnce(ctx, poller, st, ctCfg.StateFile, sm, sub, *out, stdout, log)
	}
	for {
		reloadExpired(store, deps.clk, log)
		err := poll(ctx)
		if refusedByCore(err) {
			if *every != 0 && renewedSince(store, log) {
				continue // poll again at once, with the renewed certificate
			}
			// As adapter run: this process cannot share the service's state,
			// so it stops at the core's first 401, also with --every, unless
			// the service renewed the certificate since it started.
			return standaloneRefused(err, "no CT progress was saved, so a later run finds the same entries again")
		}
		if *every == 0 {
			return err
		}
		if err != nil && ctx.Err() == nil {
			log.Error("CT poll failed; retrying next cycle", "error", err)
		}
		if deps.clk.Sleep(ctx, *every) != nil {
			return nil // stopped by a signal: a clean exit
		}
	}
}

// ctTransport is the base transport to the public CT services: through the
// proxy, if there is one, like every other call. MEISCOPE_CA_BUNDLE is not
// read: these services are public, and a file that the user of the service
// cannot read must not stop it.
func ctTransport(getenv func(string) string, deps ctDeps, creds credential.Source) (http.RoundTripper, error) {
	if deps.rt != nil {
		return deps.rt, nil
	}
	ecfg := egress.LoadConfig(getenv)
	ecfg.CABundle = ""
	t, err := egress.Transport(ecfg, creds, egress.Options{})
	if err != nil {
		return nil, err
	}
	return egress.Redacted(t, t), nil
}

// ctSetup builds the poller for ctCfg and loads its saved progress (shared
// by ct-poll and an enrolled run). deps.rt is from ctTransport.
func ctSetup(ctCfg ct.Config, deps ctDeps, creds credential.Source, log *slog.Logger) (*ct.Poller, *ct.State, error) {
	poller, err := ctCfg.NewPoller(deps.rt, deps.clk, creds)
	if err != nil {
		return nil, nil, err
	}
	poller.Log = log
	st := ct.NewState()
	if ctCfg.StateFile != "" {
		if st, err = ct.LoadState(ctCfg.StateFile); err != nil {
			return nil, nil, err
		}
	}
	return poller, st, nil
}

// ctLoop polls, then waits every, until ctx ends. A failed poll is logged
// and retried next cycle (the enrolled run).
func ctLoop(ctx context.Context, clk clock.Clock, every time.Duration, poll func(context.Context) error, log *slog.Logger) {
	for {
		if err := poll(ctx); err != nil && ctx.Err() == nil {
			log.Error("CT poll failed; retrying next cycle", "error", err)
		}
		if clk.Sleep(ctx, every) != nil {
			return
		}
	}
}

// Logged when the saved CT progress is of another mode or key (ct.State.Enter).
// The second line only with positions in logs.
const (
	ctRestartMessage = "the privacy mode or the hostname key was changed: Cert Spotter is read again from the beginning"
	ctGapMessage     = "the CT logs in MEISCOPE_CT_LOGS are not read again: a certificate that was found only there before the change is not sent under its new name"
)

func pollOnce(ctx context.Context, p *ct.Poller, st *ct.State, stateFile string, mode submitMode, sub *submit.Client, out string, stdout io.Writer, log *slog.Logger) error {
	policy := mode.policy()
	if !policy.Valid() {
		return privacy.ErrNoPolicy
	}
	// A clear collector whose tenant is metadata-only reads nothing: the CT
	// logs are not polled, not only the sending gated.
	if !mode.collectingAllowed() {
		return errModeMetadataOnly
	}
	if logs, changed := st.Enter(policy.Epoch()); changed {
		log.Warn(ctRestartMessage)
		if logs > 0 {
			log.Warn(ctGapMessage, "logs", logs)
		}
	}
	if sub != nil {
		ds, err := ownedDomains(ctx, sub, log)
		if err != nil {
			return err
		}
		if len(ds) == 0 {
			log.Warn("the core lists no owned domains: nothing to poll")
			return nil
		}
		p.Domains = ds
	}
	cycle := p.Poll(ctx, st)
	if err := ctx.Err(); err != nil {
		return err
	}
	obs := cycle.Observations()
	for src, s := range cycle.Stats {
		log.Info("CT source", "source", src, "scanned", s.Scanned, "matched", s.Matched, "new", s.New, "errors", s.Errors)
	}
	if sub == nil {
		return ctDryRun(ctx, mode, obs, out, stdout, log)
	}
	obs, lost, err := mode.apply(ctx, obs, log)
	if err != nil {
		return err
	}
	obs = append(mode.held(), obs...)
	if len(obs) > 0 {
		res, err := sub.Submit(ctx, obs)
		if err != nil {
			return fmt.Errorf("submit %d CT observations: %w", len(obs), err)
		}
		mode.noteResult(obs, res)
		log.Info("CT observations submitted", "observations", len(obs), "accepted", res.Accepted, "duplicates", res.Duplicates, "rejected", len(res.Rejected))
		for _, r := range res.Rejected {
			// An unknown code is logged once by the submitter, not per observation.
			if r.Known() {
				log.Warn("CT observation rejected by the core", "index", r.Index, "code", r.Code, "message", r.Message)
			}
		}
	}
	lost()
	cycle.Commit(st)
	if stateFile != "" {
		if err := st.Save(stateFile); err != nil {
			return err
		}
	}
	if len(cycle.Errors) > 0 {
		log.Warn("CT poll finished with source errors", "errors", len(cycle.Errors))
	}
	return nil
}

// ctDryRun writes a poll's observations to the file out, or to stdout when
// out is empty (ct-poll without a core). The checks run before
// the file is created, so a refused batch leaves no file and does not
// truncate an earlier one.
func ctDryRun(ctx context.Context, mode submitMode, obs []submit.Observation, out string, stdout io.Writer, log *slog.Logger) error {
	if out == "" {
		return writeDryRun(ctx, stdout, mode, obs, "  ", log)
	}
	obs, err := dryRunForm(ctx, mode, obs, log)
	if err != nil {
		return err
	}
	f, err := os.Create(filepath.Clean(out))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return writeDryRun(ctx, f, mode, obs, "  ", log) // the form of a form is the same
}

// maxSkippedDomainLogs is how many skipped owned domains one poll logs by name.
const maxSkippedDomainLogs = 20

// ownedDomains reads the tenant's owned domains from the core. A domain the
// poller cannot query (for example a single label) is skipped with a
// warning rather than stopping the poll for the others.
func ownedDomains(ctx context.Context, sub *submit.Client, log *slog.Logger) (ct.Domains, error) {
	names, err := sub.OwnedDomains(ctx)
	if err != nil {
		return nil, err
	}
	var ok []string
	skipped := 0
	for _, n := range names {
		if _, err := ct.ParseDomains([]string{n}); err != nil {
			if skipped++; skipped <= maxSkippedDomainLogs {
				log.Warn("owned domain skipped", "domain", platform.Clip(n, 253), "error", platform.Clip(err.Error(), 300))
			}
			continue
		}
		ok = append(ok, n)
	}
	if skipped > maxSkippedDomainLogs {
		log.Warn("more owned domains skipped than are logged one by one", "skipped", skipped, "logged", maxSkippedDomainLogs)
	}
	return ct.ParseDomains(ok)
}

func ctBaselineCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, deps ctDeps) (err error) {
	// It logs nothing itself, but parts of Go do.
	_, shown, err := newLog(stderr, platform.Config{LogLevel: "info", LogFormat: "text"}, getenv)
	if err != nil {
		return err
	}
	defer func() { shown.lastError(&err) }()
	fs := flag.NewFlagSet("ct-baseline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	domain := fs.String("domain", "", "owned domain to measure (required)")
	asJSON := fs.Bool("json", false, "print the coverage as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *domain == "" || fs.NArg() > 0 {
		return plain("usage: ct-baseline --domain example.com [--json]")
	}
	ctCfg, err := ct.LoadConfig(getenv)
	if err != nil {
		return err
	}
	ds, err := ct.ParseDomains([]string{*domain})
	if err != nil {
		return err
	}
	policy, _, release, err := holdMode(ctx, getenv)
	if err != nil {
		return err
	}
	shown.set(policy)
	defer release()
	creds, err := deps.creds(getenv)
	if err != nil {
		return err
	}
	if deps.rt, err = ctTransport(getenv, deps, creds); err != nil {
		return err
	}
	ua := ctCfg.UserAgent()
	// The collector side: Cert Spotter only, from scratch, no crt.sh (the
	// baseline would otherwise measure itself).
	p := &ct.Poller{
		Domains:     ds,
		CertSpotter: ct.NewCertSpotter(ctCfg.CertSpotterURL, deps.rt, deps.clk, ct.CertSpotterPoliteness, ua, creds),
		Clock:       deps.clk,
	}
	started := deps.clk.Now()
	cycle := p.Poll(ctx, ct.NewState())
	if len(cycle.Errors) > 0 {
		return fmt.Errorf("cert spotter: %w", errors.Join(cycle.Errors...))
	}
	crt := ct.NewCrtSh(ctCfg.CrtShURL, deps.rt, deps.clk, ct.CrtShPoliteness, ua)
	rows, err := crt.Search(ctx, ds[0])
	if err != nil {
		return err
	}
	cov := ct.ComputeCoverage(ds[0], cycle.Found, rows).Show(policy.ShowHost)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			ct.Coverage
			CertPercent float64 `json:"CertPercent"`
			NamePercent float64 `json:"NamePercent"`
			Elapsed     string  `json:"Elapsed"`
		}{cov, cov.CertPercent(), cov.NamePercent(), deps.clk.Now().Sub(started).Round(time.Millisecond).String()})
	}
	cov.Write(stdout)
	fmt.Fprintf(stdout, "elapsed:       %s (collector source: Cert Spotter API; baseline: crt.sh, unexpired)\n",
		deps.clk.Now().Sub(started).Round(time.Millisecond))
	return nil
}
