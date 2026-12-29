package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// logIn returns a logger at debug level as the commands have it, in mode p.
func logIn(p privacy.Policy, w io.Writer) (*slog.Logger, *logMode) {
	m := &logMode{}
	m.set(p)
	h := slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})
	return slog.New(privacy.NewLogHandler(h, m.current, errorText)), m
}

func TestErrorText(t *testing.T) {
	name := errors.New("zz-marker")
	_, denyErr := probe.ParseDeny("10.0.0.0/8,not-an-address")
	for want, err := range map[string]error{
		notShown: fmt.Errorf("zz-marker: %w", name),
		"a file of the collector is in use by another process":   fmt.Errorf("zz-marker: %w", statedir.ErrLocked),
		"a file or directory does not exist":                     fmt.Errorf("a: %w", &fs.PathError{Op: "open", Path: "/zz-marker", Err: fs.ErrNotExist}),
		"connection refused":                                     &url.Error{Op: "Get", URL: "https://zz-marker", Err: &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}},
		"a name does not exist in the DNS":                       &net.OpError{Op: "dial", Err: &net.DNSError{Name: "zz-marker", IsNotFound: true}},
		"the answer was HTTP 503":                                fmt.Errorf("a: %w", &ct.StatusError{URL: "https://zz-marker", StatusCode: 503}),
		"the answer was HTTP 422":                                &submit.PermanentError{Status: 422, Problem: submit.Problem{Detail: "zz-marker"}},
		"a file of the collector is too large; context canceled": errors.Join(name, statedir.ErrTooLarge, fmt.Errorf("zz-marker %w %w", context.Canceled, statedir.ErrTooLarge)),
		"scope: invalid":                                         fmt.Errorf("%w: zz-marker", scope.ErrInvalid),
		`scope: invalid: target 2: host "[hidden]" is not a single DNS name or IP address`: scopeWith(t, "zz marker"),
		"what to do": fmt.Errorf("zz-marker: %w", tell("what to do", name)),
		(&privacy.FormError{Index: 3, Field: "target.host"}).Error():                   fmt.Errorf("zz-marker: %w", &privacy.FormError{Index: 3, Field: "target.host"}),
		"the internal deny line is not valid: entry 2 is not an address or CIDR block": denyErr,
	} {
		if got := errorText(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
	if err := tell("what to do", statedir.ErrLocked); err.Error() != statedir.ErrLocked.Error() || !errors.Is(err, statedir.ErrLocked) {
		t.Errorf("tell changes the error: %v", err)
	}
}

// scopeWith returns why a scope with host as its third target is refused.
func scopeWith(t *testing.T, host string) error {
	t.Helper()
	f := newProbeFixture(t)
	f.writeScope(t, 1, func(sc *scope.Scope) {
		sc.Domains, sc.NamesByIP = nil, nil
		sc.Targets = []scope.Target{{Host: "a.example", Port: 443}, {Host: "b.example", Port: 443}, {Host: host, Port: 443}}
	})
	var log bytes.Buffer
	s, err := newProbeSchedule(f.env(nil), inMode(privacy.Full()), nil, io.Discard, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := s.source()
	if err != nil || len(signed) != 1 {
		t.Fatal(err, len(signed))
	}
	ring, err := s.keys()
	if err != nil {
		t.Fatal(err)
	}
	_, err = scope.VerifyKeyring(signed[0], ring, time.Now())
	return err
}

// TestLogsKeepNamesIn: every way in which a name comes into a log or into the
// last error of a command, in both modes.
func TestLogsKeepNamesIn(t *testing.T) {
	const marker = "zz-marker"
	ctx := context.Background()
	refuse := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"title":"zz-marker","detail":"zz-marker"}`))
	}
	client := func(t *testing.T, log *slog.Logger, h http.HandlerFunc) *submit.Client {
		t.Helper()
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		c, err := submit.New(s.URL, s.Client(), inMode(privacy.Full()), submit.WithLogger(log))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, run := range map[string]func(t *testing.T, log *slog.Logger) error{
		"probes": func(_ *testing.T, log *slog.Logger) error {
			now := time.Now()
			target := func(host string) scope.Target { return scope.Target{Host: host, Port: 443} }
			sc := &scope.Scope{
				ID: "scope-1", TenantID: "t", Version: 1, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				Targets: []scope.Target{target("a.zz-marker.example"), target("b.zz-marker.example")}, Policy: scope.ScanPolicy{DryRun: true, Deny: []string{"b.zz-marker.example"}},
			}
			_, err := runner.New(runner.Options{Logger: log}).Run(ctx, sc, nil)
			return err
		},
		"a CT source that fails": func(_ *testing.T, log *slog.Logger) error {
			p := &ct.Poller{Domains: ct.Domains{"zz-marker.example"}, Log: log, CrtSh: ct.NewCrtSh("http://zz-marker.invalid", failing{}, clock.NewFake(time.Now()), ct.Politeness{}, "")}
			return errors.Join(p.Poll(ctx, ct.NewState()).Errors...)
		},
		"a core that refuses": func(t *testing.T, log *slog.Logger) error {
			_, err := client(t, log, refuse).Submit(ctx, markedObservations())
			log.Error("not submitted", "error", err)
			return err
		},
		"a rejection with an unknown code": func(t *testing.T, log *slog.Logger) error {
			_, err := client(t, log, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"accepted":3,"duplicates":0,"rejected":[{"index":0,"code":"zz-marker","message":"zz-marker"}]}`))
			}).Submit(ctx, markedObservations())
			return err
		},
		"owned domains that are skipped": func(t *testing.T, log *slog.Logger) error {
			_, err := ownedDomains(ctx, client(t, log, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"domains":["*.zz-marker"]}`))
			}), log)
			return err
		},
		"the HTTP server": func(_ *testing.T, log *slog.Logger) error {
			platform.ServerErrors(log).Print("http: TLS handshake error from zz-marker")
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, p := range []privacy.Policy{privacy.Full(), hashingPolicy(t), {}} {
				var out bytes.Buffer
				log, m := logIn(p, &out)
				err := run(t, log)
				m.lastError(&err)
				all := fmt.Sprint(out.String(), err)
				if shows := strings.Contains(all, marker); shows != (p.Epoch() == privacy.ClearEpoch) {
					t.Errorf("%s: a name is shown: %v\n%s", p, shows, all)
				}
				if out.Len() == 0 {
					t.Errorf("%s: nothing was logged", p)
				}
			}
		})
	}
}

type failing struct{}

func (failing) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("no way to %s", r.URL)
}

// TestTheLastErrorFollowsTheSigns: with one of the two signs of metadata-only
// mode a command hides names in the error it ends with, also before it knows the
// mode; without them nothing changes.
func TestTheLastErrorFollowsTheSigns(t *testing.T) {
	config := filepath.Join(t.TempDir(), "zz-marker.json")
	if err := os.WriteFile(config, []byte(`{"zz-marker"`), 0o600); err != nil {
		t.Fatal(err)
	}
	marked := newEnrolledFixture(t, testDeps(nil).clk, 0).dir
	setMark(t, marked, "abcdefghijkl2345")
	damaged := newEnrolledFixture(t, testDeps(nil).clk, 0).dir
	setMark(t, damaged, "no id")
	unreadable := t.TempDir() // identity.pem is no file
	if err := os.Mkdir(filepath.Join(unreadable, "identity.pem"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		env   map[string]string
		shown bool
	}{
		"no sign":             {map[string]string{envStateDir: t.TempDir()}, true},
		"full":                {map[string]string{envStateDir: t.TempDir(), envPrivacyMode: "full"}, true},
		"the setting":         {map[string]string{envStateDir: t.TempDir(), envPrivacyMode: modeMetadataOnly}, false},
		"a wrong value":       {map[string]string{envStateDir: t.TempDir(), envPrivacyMode: "zz"}, false},
		"no mark can be read": {map[string]string{envStateDir: unreadable}, false},
		"no directory can be": {map[string]string{envStateDir: filepath.Join(t.TempDir(), "zz-marker\x00")}, false},
		"a bad mark":          {map[string]string{envStateDir: damaged}, false},
		"the mark":            {map[string]string{envStateDir: marked}, false},
	} {
		err := adapterCmd(context.Background(), []string{"run", "--config", config}, io.Discard, io.Discard, envOf(c.env), adapterTestDeps(nil))
		if err == nil || strings.Contains(err.Error(), "zz-marker") != c.shown {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestEveryCollectingCommandHidesItsLastError: the other commands do the same.
func TestEveryCollectingCommandHidesItsLastError(t *testing.T) {
	ctx := context.Background()
	badPort := map[string]string{envStateDir: t.TempDir(), "MEISCOPE_HEALTH_ADDR": "127.0.0.1:zz-marker"}
	for name, c := range map[string]struct {
		run func(getenv func(string) string) error
		env map[string]string
	}{
		"run": {func(getenv func(string) string) error { return runCmd(ctx, nil, io.Discard, io.Discard, getenv) }, badPort},
		"ct-poll": {func(getenv func(string) string) error {
			return ctPollCmd(ctx, nil, io.Discard, io.Discard, getenv, testDeps(nil))
		}, map[string]string{envStateDir: t.TempDir(), "MEISCOPE_CT_DOMAINS": "*.zz-marker"}},
		"ct-baseline": {func(getenv func(string) string) error {
			return ctBaselineCmd(ctx, []string{"--domain", "*.zz-marker"}, io.Discard, io.Discard, getenv, testDeps(nil))
		}, map[string]string{envStateDir: t.TempDir()}},
		"receiver": {func(getenv func(string) string) error {
			return receiverCmd(ctx, []string{"run"}, io.Discard, getenv, adapterTestDeps(nil))
		}, map[string]string{envStateDir: t.TempDir(), "MEISCOPE_RECEIVER_ENABLED": "true", "MEISCOPE_RECEIVER_ADDR": "zz-marker"}},
	} {
		if err := c.run(envOf(c.env)); err == nil || !strings.Contains(err.Error(), "zz-marker") {
			t.Errorf("%s without a sign of the mode: %v", name, err)
		}
		c.env[envPrivacyMode] = modeMetadataOnly
		if err := c.run(envOf(c.env)); err == nil || strings.Contains(err.Error(), "zz-marker") {
			t.Errorf("%s with the setting: %v", name, err)
		}
	}
}

// TestABadSettingKeepsItsValue: a value that cannot be used can be the name of a
// host. A log that must hold no name says only which setting it is, and somebody at
// the console sees why.
func TestABadSettingKeepsItsValue(t *testing.T) {
	for name, value := range map[string]string{
		"MEISCOPE_HEALTH_ADDR": "zz-marker.example", "MEISCOPE_LOG_LEVEL": "zz-marker", "MEISCOPE_LOG_FORMAT": "zz-marker", "MEISCOPE_STATUS_REMOTE": "zz-marker",
		"MEISCOPE_CORE_URL": "http://zz-marker.example", "MEISCOPE_SCOPE_REFRESH": "zz-marker", "MEISCOPE_CT_INTERVAL": "zz-marker",
		"MEISCOPE_CT_DOMAINS": "*.zz-marker", "MEISCOPE_CT_MAX_ENTRIES_PER_LOG": "zz-marker", "MEISCOPE_PROXY_URL": "zz-marker://proxy.example",
	} {
		err := checkSettings(envOf(map[string]string{name: value}))
		if err == nil || !strings.HasPrefix(err.Error(), name+": ") || !strings.Contains(err.Error(), "zz-marker") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := errorText(err); got != name+": this value cannot be used" {
			t.Errorf("%s: a log without names has %q", name, got)
		}
	}
	for name, env := range map[string]map[string]string{
		"none": nil, "a port by its name": {"MEISCOPE_HEALTH_ADDR": "127.0.0.1:http"}, "no transparency logs": {"MEISCOPE_CT_INTERVAL": "off", "MEISCOPE_CT_DOMAINS": "*.x"},
		"a line that stops only the scans": {"MEISCOPE_INTERNAL_DENY": "zz", "MEISCOPE_INTERNAL_ALLOW": "zz"},
		"files of others":                  {"MEISCOPE_CA_BUNDLE": "/none", "MEISCOPE_PROXY_CREDENTIAL": "proxy", "MEISCOPE_PROXY_URL": "http://proxy.example:3128"},
	} {
		if err := checkSettings(envOf(env)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := errors.New("zz-marker: x"); errorText(badSetting(err)) != notShown {
		t.Error("something that is no setting is shown")
	}
	for _, mode := range []string{"", modeMetadataOnly} {
		env := map[string]string{envStateDir: t.TempDir(), envPrivacyMode: mode, "MEISCOPE_LOG_LEVEL": "zz-marker"}
		err := runCmd(context.Background(), nil, io.Discard, io.Discard, envOf(env))
		if err == nil || !strings.Contains(err.Error(), "MEISCOPE_LOG_LEVEL") || strings.Contains(err.Error(), "zz-marker") != (mode == "") {
			t.Errorf("run in mode %q: %v", mode, err)
		}
	}
}

// TestGoLogOfTheService: what a package of Go writes to its own log is in the log of
// the service, which has no standard error where it could be read.
func TestGoLogOfTheService(t *testing.T) {
	flags, prefix, w := stdlog.Flags(), stdlog.Prefix(), stdlog.Writer()
	t.Cleanup(func() { stdlog.SetFlags(flags); stdlog.SetPrefix(prefix); stdlog.SetOutput(w) })
	for name, c := range map[string]struct {
		w    func(io.Writer) io.Writer
		want bool
	}{"the service": {func(w io.Writer) io.Writer { return serviceLog{w} }, true}, "a test": {func(w io.Writer) io.Writer { return w }, false}} {
		stdlog.SetOutput(io.Discard)
		var out bytes.Buffer
		if _, _, err := newLog(c.w(&out), platform.Config{LogLevel: "info", LogFormat: "json"}, envOf(map[string]string{envStateDir: t.TempDir()})); err != nil {
			t.Fatal(err)
		}
		stdlog.Print("said by Go")
		if got := strings.Contains(out.String(), "said by Go"); got != c.want {
			t.Errorf("%s: in the log: %t", name, got)
		}
	}
}

// TestTheLogOfTheServiceFollowsItsMode: what the service reads after it has the
// lock counts, not what the signs said at its start. When nobody can tell the
// mode the scopes are still fetched, and why one is refused can hold a name.
func TestTheLogOfTheServiceFollowsItsMode(t *testing.T) {
	f := newEnrolledFixture(t, clock.NewFake(time.Now()), 0)
	rt := f.runtime(t, platform.Config{})
	var out bytes.Buffer
	rt.log, rt.shown = logIn(privacy.Full(), &out)
	hashed := hashingPolicy(t)
	for name, c := range map[string]struct {
		p   privacy.Policy
		err error
	}{"metadata only": {hashed, nil}, "nobody can tell": {privacy.Policy{}, errors.New("zz-marker")}} {
		rt.readMode = func(context.Context) (privacy.Policy, error) { return c.p, c.err }
		rt.shown.set(privacy.Full())
		rt.loadMode(context.Background())
		rt.log.Error("scope refused", "error", errors.New("zz-marker"))
		if rt.shown.current().Epoch() != c.p.Epoch() || strings.Contains(out.String(), "zz-marker") {
			t.Errorf("%s: %s", name, out.String())
		}
	}
}

// constants looks up the constants of our own packages for go/types.
type constants struct {
	fset  *token.FileSet
	pkgs  map[string]*types.Package
	info  *types.Info
	build build.Context
	// files are the files of each package that build takes.
	files map[string][]*ast.File
}

func (c *constants) Import(p string) (*types.Package, error) {
	if pkg := c.pkgs[p]; pkg != nil {
		return pkg, nil
	}
	dir, ours := strings.CutPrefix(p, module)
	if !ours {
		return noPackages{}.Import(p)
	}
	b, err := c.build.ImportDir(filepath.Join("..", "..", filepath.FromSlash(dir)), 0)
	if err != nil {
		return nil, err
	}
	for _, name := range b.GoFiles {
		f, err := parser.ParseFile(c.fset, filepath.Join(b.Dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		c.files[p] = append(c.files[p], f)
	}
	conf := types.Config{Importer: c, Error: func(error) {}}
	pkg, _ := conf.Check(p, c.fset, c.files[p], c.info)
	pkg.MarkComplete()
	c.pkgs[p] = pkg
	return pkg, nil
}

// eachBuild runs check on the program as it is built for each system: a file for
// another one than this is read too.
func eachBuild(t *testing.T, check func(t *testing.T, c *constants)) {
	t.Helper()
	for name, b := range map[string]struct {
		goos string
		tags []string
	}{"linux": {"linux", nil}, "darwin": {"darwin", nil}, "windows": {"windows", nil}, "windows, installed": {"windows", []string{"msi"}}} {
		t.Run(name, func(t *testing.T) {
			ctx := build.Default
			ctx.GOOS, ctx.BuildTags = b.goos, b.tags
			check(t, readProgram(t, ctx))
		})
	}
}

func readProgram(t *testing.T, b build.Context) *constants {
	t.Helper()
	c := &constants{
		build: b,
		fset:  token.NewFileSet(), pkgs: map[string]*types.Package{}, files: map[string][]*ast.File{},
		info: &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}},
	}
	if _, err := c.Import(thisCommand); err != nil {
		t.Fatal(err)
	}
	if len(c.files) < 20 {
		t.Fatalf("only %d packages of the program were read", len(c.files))
	}
	return c
}

// notConstant are the functions that log a text which is not constant, and why
// it holds no name.
var notConstant = map[string]string{
	"internal/platform goErrors.Write":   "one of two constants of the same file",
	"internal/buffer Stream.logError":    "it passes on a constant: its callers are looked at",
	"internal/scopesync Set.Drop":        "the reasons are constants of enrolled.go",
	"internal/adapter/azure base.finish": "the name of the adapter, and the keys of its statistics",
	"internal/buffer Stream.load":        "asideText has two texts",
	"internal/buffer Buffer.settleKeys":  "asideText has two texts",
}

// TestLogTextsAreConstant: the log handler lets the message and the keys of a
// record pass, and errorText what tell and plain were given, so all of them are
// constant.
func TestLogTextsAreConstant(t *testing.T) { eachBuild(t, logTextsAreConstant) }

func logTextsAreConstant(t *testing.T, c *constants) {
	t.Helper()
	first := map[string]int{ // where the message is
		"Debug": 0, "Info": 0, "Warn": 0, "Error": 0, "DebugContext": 1, "InfoContext": 1, "WarnContext": 1, "ErrorContext": 1, "Log": 2, "LogAttrs": 2, "With": -1,
		"logError": 0, "tell": 0, "plain": 0, "bad": 0,
	}
	calls, excused := 0, map[string]bool{}
	for p, files := range c.files {
		for _, f := range files {
			for _, d := range f.Decls {
				in := strings.TrimPrefix(p, module) + " " + funcName(d)
				ast.Inspect(d, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					name := ""
					switch fun := call.Fun.(type) {
					case *ast.SelectorExpr:
						if name = fun.Sel.Name; name == "plain" || imported(c.info, fun) == "net/http.Error" {
							return true // other functions
						}
					case *ast.Ident:
						name = fun.Name
					}
					at, logs := first[name]
					if !logs || len(call.Args) <= at || len(call.Args) == 0 || strings.HasSuffix(types.ExprString(call.Fun), "ounts.Log") {
						return true // also err.Error()
					}
					if name == "bad" && p != module+"internal/scope" {
						return true
					}
					calls++
					bad := func(e ast.Expr, what string) {
						if notConstant[in] != "" {
							excused[in] = true
							return
						}
						t.Errorf("%s: %s of %s is not constant: %s", c.fset.Position(e.Pos()), what, name, types.ExprString(e))
					}
					if at >= 0 && c.info.Types[call.Args[at]].Value == nil {
						bad(call.Args[at], "the text")
					}
					if name == "tell" || name == "plain" || name == "bad" {
						return true
					}
					for i := at + 1; i < len(call.Args); i += 2 {
						e := call.Args[i]
						if _, attr := e.(*ast.CallExpr); attr || call.Ellipsis.IsValid() {
							i--
							if call.Ellipsis.IsValid() && i+2 >= len(call.Args) {
								break
							}
							continue
						}
						if c.info.Types[e].Value == nil {
							bad(e, "a key")
						}
					}
					return true
				})
			}
		}
	}
	if calls < 90 {
		t.Errorf("only %d calls were found", calls)
	}
	for in := range notConstant {
		if !excused[in] {
			t.Errorf("notConstant names %s, which logs only constants", in)
		}
	}
}

// TestKnownErrorsAreComplete: each exported error of the program is in
// knownErrors, or here with the reason why it cannot be in a log.
func TestKnownErrorsAreComplete(t *testing.T) { eachBuild(t, knownErrorsAreComplete) }

func knownErrorsAreComplete(t *testing.T, c *constants) {
	t.Helper()
	without := []string{
		"internal/hostmask",         // package privacy turns them into reasons
		"internal/logfile",          // the log itself: its errors cannot be in it
		"internal/winsec",           // statedir turns them into its own
		"internal/fsutil/powerloss", // tests
	}
	var have []string
	for _, f := range c.files[thisCommand] {
		if path.Base(filepath.ToSlash(c.fset.Position(f.Pos()).Filename)) != "logmode.go" {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				have = append(have, imported(c.info, s))
			}
			return true
		})
	}
	found := 0
	for p, pkg := range c.pkgs {
		if slices.Contains(without, strings.TrimPrefix(p, module)) {
			continue
		}
		for _, name := range pkg.Scope().Names() {
			if v, ok := pkg.Scope().Lookup(name).(*types.Var); ok && strings.HasPrefix(name, "Err") && v.Exported() {
				if found++; !slices.Contains(have, p+"."+name) {
					t.Errorf("%s.%s is not in knownErrors", p, name)
				}
			}
		}
	}
	if found < 50 {
		t.Errorf("only %d errors were found", found)
	}
}
