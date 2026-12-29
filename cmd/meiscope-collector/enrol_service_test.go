package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// fakeService is an enrolService for tests of restartAndWait.
type fakeService struct {
	restartErr error
	id         string
	statusErr  error
	pid        uint32
	pidErr     error
	port       uint32
	portErr    error
	statuses   int
}

func (f *fakeService) service() enrolService {
	return enrolService{
		restart: func(context.Context) error { return f.restartErr },
		pid:     func() (uint32, error) { return f.pid, f.pidErr },
		portPID: func() (uint32, error) { return f.port, f.portErr },
		status: func(context.Context) (string, error) {
			f.statuses++
			return f.id, f.statusErr
		},
		logFile: `C:\ProgramData\Meiscope Collector\logs\collector.log`,
	}
}

// TestRestartAndWaitEnrolled: a service that reports the right collector id
// and holds its own port is accepted.
func TestRestartAndWaitEnrolled(t *testing.T) {
	f := (&fakeService{id: "collector-1", pid: 42, port: 42}).service()
	if err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now())); err != nil {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitComparesTheProcessAtThePort: a stale process at the port
// is never reported as success.
func TestRestartAndWaitComparesTheProcessAtThePort(t *testing.T) {
	f := (&fakeService{id: "collector-1", pid: 42, port: 99}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now()))
	if err == nil || !strings.Contains(err.Error(), "the process at the port is 99, the service 42") {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitComparesTheCollectorID: a service that reports another
// collector is never reported as success.
func TestRestartAndWaitComparesTheCollectorID(t *testing.T) {
	f := (&fakeService{id: "other", pid: 42, port: 42}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now()))
	if err == nil || !strings.Contains(err.Error(), "collector other, not collector-1") {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitRefusesAFailedRestart: when the service does not restart,
// the command never reports success.
func TestRestartAndWaitRefusesAFailedRestart(t *testing.T) {
	f := (&fakeService{restartErr: errors.New("no such service")}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clock.NewFake(time.Now()))
	if err == nil || !strings.Contains(err.Error(), "could not be restarted") {
		t.Fatalf("restartAndWait: %v", err)
	}
}

// TestRestartAndWaitStopsAfterTheLimit: a service that never comes up is
// waited for the limit only.
func TestRestartAndWaitStopsAfterTheLimit(t *testing.T) {
	start := time.Now()
	clk := clock.NewFake(start)
	f := (&fakeService{id: "collector-1", pid: 42, port: 99}).service()
	err := restartAndWait(context.Background(), f, "collector-1", clk)
	if err == nil {
		t.Fatal("restartAndWait reported success although the port is held by another process")
	}
	if waited := clk.Now().Sub(start); waited < waitLimit {
		t.Errorf("stopped after %v, before the %v limit", waited, waitLimit)
	}
}

// TestEnrolNotUpSaysTheCodeIsUsed: the error of a service that did not come up
// says that the enrolment worked and the code is used, and names the log.
func TestEnrolNotUpSaysTheCodeIsUsed(t *testing.T) {
	err := enrolNotUp(errors.New("the reason"), `C:\ProgramData\Meiscope Collector\logs\collector.log`)
	if !strings.Contains(err.Error(), enrolWorked) {
		t.Errorf("the error does not say the code is used: %v", err)
	}
	if !strings.Contains(err.Error(), "collector.log") {
		t.Errorf("the error does not name the log: %v", err)
	}
}

// takeIdentityLock takes the identity lock of dir for a moment. It fails with
// statedir.ErrLocked while another process holds it.
func takeIdentityLock(dir string) error {
	d, err := statedir.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	l, err := d.Lock(context.Background(), identity.LockFile, statedir.Exclusive, 0)
	if err != nil {
		return err
	}
	return l.Unlock()
}

// TestEnrolRestartComesAfterTheLockIsFree: the finish, which restarts the
// service, runs only after the identity lock is free again.
func TestEnrolRestartComesAfterTheLockIsFree(t *testing.T) {
	core := enroltest.NewCore(t)
	dir := t.TempDir()
	getenv := enrolEnv(core, dir)
	deps := testEnrolDeps("mse1_restart_lock\n")
	deps.finish = func(context.Context, platform.Config, *identity.Store, string, io.Writer, io.Writer) error {
		if err := takeIdentityLock(getenv(envStateDir)); err != nil {
			t.Errorf("the identity lock is not free before the restart: %v", err)
		}
		return nil
	}
	var out, errb bytes.Buffer
	if err := enrolCmd(context.Background(), []string{"--token-file", "-"}, &out, &errb, getenv, deps); err != nil {
		t.Fatalf("enrol: %v (%s)", err, errb.String())
	}
}
