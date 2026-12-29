//go:build msi

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/uvamai/meiscope-collector/internal/advice"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/logfile"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/settings"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/winsec"
	"github.com/uvamai/meiscope-collector/internal/winservice"
)

const serviceUsage = `
  service prepare      make the folders of the installed collector and restrict its Windows service; safe to repeat
  service run          for Windows only: the service itself
  service remove-state remove the state, logs and settings of a removed collector; the installer calls it
`

// Files in the folder of the logs. Only the service writes there: it could leave a
// link in its own folder, which would lead a command of an administrator astray.
const (
	logDir       = "logs"
	logFile      = "collector.log"
	crashLogFile = "crash.log"
)

// serviceCmd is called before the settings are read: prepare makes the folder that
// they are in, and the service has no standard error to complain to.
func serviceCmd(args []string, stdout, stderr io.Writer, process func(string) string) int {
	var err error
	if len(args) == 0 {
		fmt.Fprint(stderr, usage+serviceUsage)
		return 2
	}
	switch args[0] {
	case "run":
		err = winservice.Run(func(ctx context.Context) (winservice.Job, error) { return startService(ctx, process) })
	case "prepare":
		err = prepareService(stdout)
	case "remove-state":
		err = removeStateCmd(stdout, stderr, process, args[1:])
	default:
		fmt.Fprint(stderr, usage+serviceUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "meiscope-collector service: %v\n", err)
		return 1
	}
	return 0
}

// installDir is the folder of the installed collector in ProgramData.
func installDir() string { return filepath.Dir(identity.DefaultDir()) }

// startService checks that this process is the service as it was installed and that
// its folders are safe. Nothing is written before that.
func startService(ctx context.Context, process func(string) string) (winservice.Job, error) {
	var none winservice.Job
	token, err := winservice.OwnToken()
	if err != nil {
		return none, winservice.Refuse(winservice.WrongAccount, err)
	}
	if err := winservice.CheckToken(token, winsec.ServiceSID); err != nil {
		return none, err
	}
	logs := filepath.Join(installDir(), logDir)
	for _, d := range []struct {
		path string
		rule winsec.Rule
		bad  winservice.Event
	}{
		{installDir(), winsec.ServiceReads, winservice.BadFolder},
		{identity.DefaultDir(), winsec.ServiceWrites, winservice.BadStateFolder},
		{logs, winsec.ServiceWrites, winservice.BadLogFolder},
	} {
		root, err := winsec.OpenRoot(d.path, d.rule)
		if err != nil {
			return none, winservice.Refuse(d.bad, err)
		}
		_ = root.Close()
	}

	file, err := logfile.Open(filepath.Join(logs, logFile), 0, 0)
	if err != nil {
		return none, winservice.Refuse(winservice.BadLogFolder, err)
	}
	out := serviceLog{winservice.WatchLog(file, winservice.FromContext(ctx))}
	log, err := platform.NewLogger(out, platform.Config{LogLevel: platform.DefaultLogLevel, LogFormat: platform.DefaultLogFormat}, nil)
	if err != nil {
		return none, errors.Join(err, file.Close())
	}
	refuse := func(e winservice.Event, err error) (winservice.Job, error) {
		log.Error("the service was not started", "error", err)
		return none, errors.Join(winservice.Refuse(e, err), file.Close())
	}
	crash, err := winservice.OpenCrashLog(filepath.Join(logs, crashLogFile))
	if err == nil {
		err = errors.Join(debug.SetCrashOutput(crash, debug.CrashOptions{}), crash.Close())
	}
	if err != nil {
		return refuse(winservice.BadLogFolder, err)
	}
	// What Go itself reads is in the process, wherever the settings are.
	for _, g := range []struct {
		err error
		bad winservice.Event
	}{
		{devCredentialGuard(), winservice.DevCredentials},
		{httpDebugGuard(process), winservice.HTTPDebug},
		{crashReportGuard(runtime.GOOS, process), winservice.CrashReport},
	} {
		if g.err != nil {
			return refuse(g.bad, g.err)
		}
	}
	getenv, warnings, err := settingsFrom(process)
	if err != nil {
		return refuse(winservice.BadSettings, err)
	}
	// Before the first event says that it started. The value stays out of the log,
	// which can be one that must hold no name; prepare shows it.
	if err := checkSettings(getenv); err != nil {
		return refuse(winservice.BadSettings, errors.New(errorText(err)))
	}
	for _, w := range warnings {
		log.Warn("the settings come from the settings file only", "detail", w)
	}
	return winservice.Job{
		Run: func(ctx context.Context) error { return runCmd(ctx, nil, io.Discard, out, getenv) },
		Ended: func(o winservice.Outcome) {
			switch {
			case o.Late:
				log.Error("the collector did not stop in time and is ended", "limit", winservice.StopLimit.String())
				return // it still writes to the log
			case o.Err != nil: // runCmd has taken the names out of it
				log.Error("the collector ended with an error", "error", o.Err)
			default:
				log.Info("the collector stopped")
			}
			_ = file.Close()
		},
	}, nil
}

// prepareService brings the machine to where the service starts. It changes
// nothing before it knows that the service is ours, and it never changes a folder
// or a file that is there: one that is not as it must be stops it.
func prepareService(stdout io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return notElevated(err)
	}
	if err != nil {
		return fmt.Errorf("the service manager of Windows: %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(winservice.Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("there is no service %s: the installer makes it. Repair the installation", winservice.Name)
	}
	if err != nil {
		return fmt.Errorf("the service %s: %w", winservice.Name, err)
	}
	defer func() { _ = s.Close() }()
	c, err := s.Config()
	if err != nil {
		return fmt.Errorf("the service %s: %w", winservice.Name, err)
	}
	if err := (winservice.Installed{Type: c.ServiceType, Account: c.ServiceStartName, Command: c.BinaryPathName}).Check(exe); err != nil {
		return fmt.Errorf("%w. Nothing was changed. Repair the installation", err)
	}

	if err := prepareFolders(installDir()); err != nil {
		return err
	}
	if err := winservice.Harden(s); err != nil {
		return err
	}
	getenv, err := settings.Load(installDir())
	if err == nil {
		err = checkSettings(getenv)
	}
	if err != nil {
		return fmt.Errorf("the service is ready, but it will not start with these settings: %w", err)
	}
	fmt.Fprintf(stdout, "The service %s is ready. Its folder is %s.\n", winservice.Name, installDir())
	if q, err := s.Query(); err == nil && q.State != svc.Stopped {
		fmt.Fprintf(stdout, "It is running. To use what was changed, %s.\n", advice.Restart("windows"))
	}
	return nil
}

func prepareFolders(dir string) error {
	if err := winsec.MakeDir(dir, winsec.ServiceReads); err != nil {
		return notOurs(err)
	}
	for _, name := range []string{filepath.Base(identity.DefaultDir()), logDir} {
		path := filepath.Join(dir, name)
		if err := winsec.MakeDir(path, winsec.ServiceWrites); err != nil {
			return notOurs(err)
		}
		root, err := statedir.OpenRoot(path, true) // makes the file that keeps it
		if err != nil {
			return notOurs(err)
		}
		if name == logDir {
			err = checkLogs(root)
		}
		_ = root.Close()
		if err != nil {
			return err
		}
	}
	root, err := winsec.OpenRoot(dir, winsec.ServiceReads)
	if err != nil {
		return notOurs(err)
	}
	defer func() { _ = root.Close() }()
	f, err := winsec.Create(root, settings.File, winsec.ServiceReads)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(settings.Template)
	return errors.Join(err, f.Close())
}

// checkLogs looks for a file the service cannot write its log to, or that
// others may read or change. The message names which of the two it is.
func checkLogs(root *os.Root) error {
	for _, name := range []string{logFile, crashLogFile} {
		if err := winsec.ServiceCanWrite(root, name); err != nil {
			path := filepath.Join(root.Name(), name)
			if errors.Is(err, winsec.ErrRefused) {
				return fmt.Errorf("the file %s is not as the service needs it: others may read or change it (%w). It was not changed. Fix the rights, or move the file away as an administrator; the service makes a new one. Then run this again", path, err)
			}
			return fmt.Errorf("the file %s is not as the service needs it: %w. When the service cannot write to it, it does not start. It was not changed. Close the program that has it open, or move it away as an administrator; the service makes a new one. Then run this again", path, err)
		}
	}
	return nil
}

func notOurs(err error) error {
	if errors.Is(err, winsec.ErrRefused) || errors.Is(err, statedir.ErrRefused) {
		return fmt.Errorf("%w. It is not as the installer makes it, so somebody else may have made it: it was not changed. Look at what is in it, move it away as an administrator, and run this again", err)
	}
	return err
}

// removeStateCmd removes the state, logs and settings of a collector that the
// installer has removed. It runs only when the service is gone. The state goes
// only with DELETESTATE=1, and never when Windows rollback is switched off.
// What cannot be removed is named and the removal goes on. args are the
// KEY=value pairs the installer puts after the command (DELETESTATE=1,
// DISABLEROLLBACK=1); the process environment is checked before them.
func removeStateCmd(stdout, stderr io.Writer, getenv func(string) string, args []string) error {
	passed := map[string]string{}
	for _, a := range args {
		if k, v, ok := strings.Cut(a, "="); ok {
			passed[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	lookup := func(name string) string {
		if v, ok := passed[name]; ok {
			return v
		}
		return getenv(name)
	}
	deleteState := strings.TrimSpace(lookup("DELETESTATE")) == "1"
	rollbackOff := strings.TrimSpace(lookup("DISABLEROLLBACK")) == "1"
	if err := removeStateDecide(serviceGone, deleteState, rollbackOff); err != nil {
		return err
	}
	root, err := winsec.OpenRoot(installDir(), winsec.ServiceReads)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	report := func(err error) { fmt.Fprintln(stderr, err) }
	winsec.RemoveRoot(root, logDir, report)
	winsec.RemoveRoot(root, settings.File, report)
	if deleteState {
		winsec.RemoveRoot(root, filepath.Base(identity.DefaultDir()), report)
		// If Windows rolls the removal back, the service comes back without its
		// identity: say that a new enrolment is needed.
		fmt.Fprintln(stdout, "the state was removed; if the removal is rolled back, the collector needs a new enrolment")
	}
	winsec.RemoveRootSelf(root, report)
	return nil
}

// serviceGone returns nil when the service of the collector is not there, or
// why the state must stay.
func serviceGone() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("the service manager of Windows: %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(winservice.Name)
	switch {
	case err == nil:
		_ = s.Close()
		return errors.New("the service is still there: the state was not removed")
	case !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return fmt.Errorf("the service %s: %w", winservice.Name, err)
	}
	return nil
}
