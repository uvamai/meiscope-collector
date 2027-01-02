// Command meiscope-collector is the Meiscope collector: an outbound-only
// probe and adapter runner deployed in customer networks.
//
// run serves /healthz. A collector enrolled with "enrol" (an identity in
// MEISCOPE_STATE_DIR) then talks to the core over mTLS only: it renews its
// certificate, refreshes and verifies the signed scopes from the core, polls
// Certificate Transparency for the owned domains and serves GET /status. A
// collector that is not enrolled can instead probe the scope in
// MEISCOPE_SCOPE_FILE, verified against the pinned keys in
// MEISCOPE_SCOPE_KEYS, on its rescan schedule, as a dry run: release
// builds send observations to the core only from an enrolled host.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

const usage = `Usage: meiscope-collector <command> [flags]

Commands:
  version             print build information
  run                 run the collector: /healthz; once enrolled, renewal, scopes and CT over mTLS (docs/install.md);
                      not enrolled, a dry run of the probe schedule when MEISCOPE_SCOPE_FILE is set (docs/probe.md)
  enrol --token-file F [--core-url U] [--replace]
                      enrol with the core once: key on this host, certificate from the core (docs/install.md)
  ct-poll [--every 1h] poll Certificate Transparency for the owned domains (docs/ct.md)
  ct-baseline --domain D  coverage of the CT poller against the crt.sh baseline
  receiver run         run the optional log-push receiver (disabled by default; docs/install.md)
  credential init|set|delete|list  manage the age-encrypted credential file (docs/install.md)
  privacy init|rotate|export|status|disable  set up metadata-only mode, change or copy its key, show its state, or end it;
                      this version does not offer the mode, so init and rotate only say so
  adapter list|run     run read-only adapters such as osquery (docs/adapters.md)

Observations are sent to the core only from an enrolled host, with the collector certificate over the
connection pinned at enrolment. With MEISCOPE_CORE_URL set and no identity, run (with a scope file),
adapter run and ct-poll stop with an error (development builds warn and submit); without
MEISCOPE_CORE_URL they do a dry run.
`

// idleInterval is how often the placeholder run loop reports that it is idle.
const idleInterval = time.Minute

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if err := noMemoryImage(); err != nil {
		fmt.Fprintf(stderr, "meiscope-collector: after a crash the system may write the memory of this process, with its keys, to a file (%v)\n", err)
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage+serviceUsage)
		return 2
	}
	if installed && args[0] == "service" {
		return serviceCmd(args[1:], stdout, stderr, getenv)
	}
	if args[0] != "version" && args[0] != "help" && args[0] != "-h" && args[0] != "--help" {
		// What Go itself reads is in the process, wherever the settings are.
		err := errors.Join(devCredentialGuard(), httpDebugGuard(getenv), crashReportGuard(runtime.GOOS, getenv))
		var warnings []string
		if err == nil {
			getenv, warnings, err = settingsFrom(getenv)
		}
		if err != nil {
			fmt.Fprintf(stderr, "meiscope-collector: %v\n", err)
			return 1
		}
		for _, w := range warnings {
			fmt.Fprintf(stderr, "meiscope-collector: warning: %s\n", w)
		}
	}
	defer openReaders.closeAll() // the vault's tokens end with the process
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "meiscope-collector %s (commit %s)\n", platform.Version, platform.Commit)
	case "run":
		if installed {
			err = errors.New("the installed collector runs as the Windows service " + winservice.Name + ", and only so")
			break
		}
		err = runCmd(ctx, args[1:], stdout, stderr, getenv)
	case "enrol":
		err = enrolCmd(ctx, args[1:], stdout, stderr, getenv, defaultEnrolDeps())
	case "ct-poll":
		err = ctPollCmd(ctx, args[1:], stdout, stderr, getenv, defaultCTDeps())
	case "ct-baseline":
		err = ctBaselineCmd(ctx, args[1:], stdout, stderr, getenv, defaultCTDeps())
	case "receiver":
		err = receiverCmd(ctx, args[1:], stderr, getenv, defaultAdapterDeps())
	case "credential":
		err = credentialCmd(ctx, args[1:], os.Stdin, stdout, stderr, getenv)
	case "privacy":
		err = privacyCmd(ctx, args[1:], os.Stdin, stdout, stderr, getenv)
	case "adapter":
		err = adapterCmd(ctx, args[1:], stdout, stderr, getenv, defaultAdapterDeps())
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage+serviceUsage)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage+serviceUsage)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "meiscope-collector %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func runCmd(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) (err error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	shown := newLogMode(getenv)
	defer func() { shown.lastError(&err) }()
	cfg, err := platform.LoadConfig(getenv)
	if err != nil {
		return badSetting(err)
	}
	log, m, err := newLog(stderr, cfg, getenv)
	if err != nil {
		return err
	}
	shown = m
	vaultService.Store(true)
	defer vaultService.Store(false)
	oldNote := vaultNote
	vaultNote = func(s string) { log.Warn("vault", "detail", s) }
	defer func() { vaultNote = oldNote }()
	dir := stateDir(getenv)
	// An enrol --replace that a power loss cut off is ended before anything
	// reads the identity. A lock in use is an enrol under way: it ends it. A
	// directory that cannot be read (no journal found) is shareMode's to report.
	if found, err := identity.Recover(dir); found && err != nil && !errors.Is(err, statedir.ErrLocked) {
		return fmt.Errorf("the state directory: %w", err)
	} else if found && err == nil {
		log.Warn("an interrupted enrol --replace was ended: the new identity is kept if it was saved whole, otherwise the old one is back", "state_directory", dir)
	}
	// Waits for an enrol that is under way.
	mode, enrolled, err := shareMode(ctx, dir, statedir.LockWait)
	if err != nil && !enrolled {
		return err
	}
	if err != nil {
		log.Warn("waited for the lock in vain", "error", err)
	}
	defer func() { giveBack(mode) }()
	if err := identity.Clean(dir); err != nil {
		log.Warn("temporary files that an interrupted enrolment or renewal left in the state directory could not be removed; one of them can hold a private key, readable by its owner only", "state_directory", dir, "error", err)
	}
	if enrolled {
		rt, err := newEnrolledRuntime(getenv, cfg, log, defaultEnrolledDeps())
		if err != nil {
			return err
		}
		rt.mode, rt.shown = mode, shown
		ln, err := net.Listen("tcp", cfg.HealthAddr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", cfg.HealthAddr, err)
		}
		err = serveWith(ctx, ln, log, idleInterval, rt.sched, rt, cfg.StatusRemote)
		mode = rt.mode // it may have been taken only later
		return err
	}
	// Not enrolled. Without a scope file there is nothing to probe: serve
	// /healthz so that a service started before "enrol" does not crash-loop.
	// With one, the schedule is a dry run unless MEISCOPE_CORE_URL is set;
	// submitting without an identity is for development builds only.
	submits := false
	switch {
	case getenv(envScopeFile) == "":
		winservice.Report(ctx, winservice.NotEnrolled)
		log.Warn("this collector is not enrolled (no identity in the state directory): nothing is collected or sent; run \"meiscope-collector enrol\" (docs/install.md)", "state_directory", dir)
	case cfg.CoreURL == "":
	case !unenrolledSubmitAllowed:
		return errNotEnrolled(dir)
	default:
		log.Warn(unenrolledWarning, "state_directory", dir, "trusts", "the system roots")
		submits = true
	}
	var form modeSource
	if getenv(envScopeFile) != "" { // without one nothing is collected
		policy, err := modeToCollect(ctx, getenv, false)
		if err != nil {
			return err
		}
		form = inMode(policy)
		shown.set(policy)
	}
	var sub *submit.Client
	if submits {
		if sub, err = submit.New(cfg.CoreURL, nil, form, submit.WithLogger(log)); err != nil {
			return err
		}
	}
	sched, err := newProbeSchedule(getenv, form, sub, stdout, log)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.HealthAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.HealthAddr, err)
	}
	return serve(ctx, ln, log, idleInterval, sched)
}

// serve runs the health server on ln, and the probe schedule when sched is
// not nil, until ctx ends.
func serve(ctx context.Context, ln net.Listener, log *slog.Logger, interval time.Duration, sched *probeSchedule) error {
	return serveWith(ctx, ln, log, interval, sched, nil, false)
}

// serveWith is serve with, when rt is not nil, an enrolled collector's
// calls to the core running alongside and GET /status served. Only /healthz
// answers non-loopback callers; /status does too when remoteStatus
// (MEISCOPE_STATUS_REMOTE) is set (listenerGuard).
func serveWith(ctx context.Context, ln net.Listener, log *slog.Logger, interval time.Duration, sched *probeSchedule, rt *enrolledRuntime, remoteStatus bool) error {
	handler := platform.HealthHandler()
	if rt != nil {
		handler = rt.handler(handler)
		rtCtx, stopRT := context.WithCancel(ctx)
		rtDone := make(chan struct{})
		go func() { defer close(rtDone); rt.run(rtCtx) }()
		defer func() { stopRT(); <-rtDone }()
	}
	if sched != nil {
		handler = controlHandler(handler, sched.gate, sched.run, log)
		probeCtx, stopProbe := context.WithCancel(ctx)
		probeDone := make(chan struct{})
		go func() { defer close(probeDone); sched.loop(probeCtx) }()
		defer func() { stopProbe(); <-probeDone }()
	}
	srv := &http.Server{
		Handler:           listenerGuard(handler, remoteStatus),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		ErrorLog:          platform.ServerErrors(log),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	log.Info("collector started", "health_addr", ln.Addr().String())

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("collector stopping")
			shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutdownCtx); err != nil {
				return fmt.Errorf("shutdown: %w", err)
			}
			return nil
		case err := <-errc:
			return fmt.Errorf("health server: %w", err)
		case <-ticker.C:
			switch {
			case rt != nil:
				rt.idle()
			case sched == nil:
				log.Info("idle: no scan scope configured (MEISCOPE_SCOPE_FILE)")
			}
		}
	}
}
