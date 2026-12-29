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
  service check | start | stop | remove-state
                       for the installer only: remove-state deletes what a removed collector leaves behind
`

// fromInstaller follows prepare when the installer calls it. The installer keeps no
// output of a program, so the event log gets the reason of a failure.
const fromInstaller = "from-installer"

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
	switch command := strings.Join(args, " "); {
	case command == "run":
		err = winservice.Run(func(ctx context.Context) (winservice.Job, error) { return startService(ctx, process) })
	case command == "prepare":
		err = prepareService(stdout)
	case command == "prepare "+fromInstaller, command == "check":
		if command == "check" {
			err = checkBefore(installDir())
		} else {
			err = prepareService(stdout)
		}
		switch {
		case errors.As(err, new(settingsRefused)):
			winservice.NewEventLog().Report(winservice.PrepareSettings)
		case err != nil:
			winservice.NewEventLog().Report(winservice.PrepareFailed)
		}
	case command == "start":
		if err = withService(startInstalled); err != nil {
			winservice.NewEventLog().Report(winservice.StartFailed)
		}
	case command == "stop":
		err = withService(stopInstalled)
	case args[0] == "remove-state":
		var s removalSwitches
		if s, err = parseRemoval(args[1:]); err != nil {
			fmt.Fprintf(stderr, "meiscope-collector service: %v\n%s", err, usage+serviceUsage)
			return 2
		}
		err = removeStateCmd(stdout, winservice.NewEventLog(), s)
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
	if err := loadAndCheck(installDir()); err != nil {
		return settingsRefused{fmt.Errorf("the service is ready, but it will not start with these settings: %w", err)}
	}
	fmt.Fprintf(stdout, "The service %s is ready. Its folder is %s.\n", winservice.Name, installDir())
	if q, err := s.Query(); err == nil && q.State != svc.Stopped {
		fmt.Fprintf(stdout, "It is running. To use what was changed, %s.\n", advice.Restart("windows"))
	}
	return nil
}

// settingsRefused is the error of prepareService when only the settings are wrong.
type settingsRefused struct{ error }

func (e settingsRefused) Unwrap() error { return e.error }

func loadAndCheck(dir string) error {
	getenv, err := settings.Load(dir)
	if err != nil {
		return err
	}
	return checkSettings(getenv)
}

// checkBefore says why this version could not work with what an earlier installation
// left in dir. It changes nothing. What is not there is made later.
func checkBefore(dir string) error {
	for path, rule := range map[string]winsec.Rule{dir: winsec.ServiceReads, identity.DefaultDir(): winsec.ServiceWrites, filepath.Join(dir, logDir): winsec.ServiceWrites} {
		root, err := winsec.OpenRoot(path, rule)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return notOurs(err)
		}
		_ = root.Close()
	}
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := loadAndCheck(dir); err != nil {
		return settingsRefused{err}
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
				return fmt.Errorf("the file %s is not as the service needs it: others may read or change it, or it is not a file of its own (%w). It was not changed. Fix the rights, or move the file away as an administrator; the service makes a new one. Then run this again", path, err)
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

// removeStateCmd deletes the state, the logs and the settings of a collector that the
// installer has removed, and their folder when it is then empty. It does so only with
// DELETESTATE=1, only when the service is gone and never when Windows rollback is
// switched off. What cannot be deleted is named and the deletion goes on. The outcome
// goes to the event log too: the installer keeps no output of a program.
func removeStateCmd(stdout io.Writer, events *winservice.Reporter, s removalSwitches) error {
	outer := installDir()
	if !s.deleteState {
		fmt.Fprintf(stdout, "The settings, the state and the logs stay in %s: DELETESTATE=1 was not given.\n", outer)
		return nil
	}
	left, err := deleteState(outer, s)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(stdout, "There is no folder %s, so there is nothing to delete.\n", outer)
		return nil
	}
	if err != nil {
		left = []string{err.Error()}
	}
	if len(left) > 0 {
		events.Report(winservice.StateNotDeleted.Listing(left))
		return fmt.Errorf("not everything in %s was deleted: %s", outer, strings.Join(left, "; "))
	}
	events.Report(winservice.StateDeleted)
	fmt.Fprintln(stdout, winservice.StateDeleted.Text)
	return nil
}

// deleteState returns what could not be deleted, or why nothing was.
func deleteState(outer string, s removalSwitches) (left []string, err error) {
	if err := removeStateDecide(serviceGone, s); err != nil {
		return nil, err
	}
	root, err := winsec.OpenRoot(outer, winsec.ServiceReads)
	if err != nil {
		return nil, err
	}
	report := func(err error) { left = append(left, err.Error()) }
	for _, name := range []string{filepath.Base(identity.DefaultDir()), logDir, settings.File} {
		winsec.RemoveRoot(root, name, report)
	}
	_ = root.Close() // or the folder could not go
	winsec.RemoveEmptyDir(outer, report)
	return left, nil
}

// serviceGone returns nil when the service of the collector is not there, or why the
// state must stay. A service that Windows has marked for deletion is gone: it cannot
// start again. Such a one stays in the list while a program, like the window with the
// services, has it open.
func serviceGone() error {
	still := errors.New("the service is still there: nothing was deleted")
	err := withService(func(s *mgr.Service) error {
		const same = windows.SERVICE_NO_CHANGE
		err := windows.ChangeServiceConfig(s.Handle, same, same, same, nil, nil, nil, nil, nil, nil, nil) // changes nothing
		if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			return still
		}
		if q, err := s.Query(); err != nil || q.State != svc.Stopped {
			return still
		}
		return nil
	})
	if errors.Is(err, errNoService) {
		return nil
	}
	return err
}
