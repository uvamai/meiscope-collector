package runner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/scope"
)

// TestDeadlineEndsTheRun: the schedule gives a run the scope's not_after as
// its deadline. At that moment the run ends, every connection it opened is
// closed and no new one is made. An attempt the deadline cut off is not a
// result: it gives no observation and counts as not run.
func TestDeadlineEndsTheRun(t *testing.T) {
	var servers []*listener
	var targets []scope.Target
	for range 12 {
		l := silentServer(t)
		servers = append(servers, l)
		targets = append(targets, scope.Target{Host: "127.0.0.1", Port: l.port()})
	}
	count := func() (open, conns int32) {
		for _, l := range servers {
			open += l.open.Load()
			conns += l.conns.Load()
		}
		return open, conns
	}
	sc := testScope(targets...)
	sc.Policy.ConnectTimeoutSeconds, sc.Policy.RatePer24, sc.Policy.Burst = 15, 5, 4
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	var s sink
	rep, err := New(Options{Workers: 8}).Run(ctx, sc, s.emit)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	time.Sleep(100 * time.Millisecond)
	open, before := count()
	time.Sleep(500 * time.Millisecond)
	_, after := count()
	if open != 0 || before < maxPerHost || after != before {
		t.Fatalf("open %d, connections %d then %d", open, before, after)
	}
	if len(s.obs) != 0 || rep.NotRun != len(targets) {
		t.Fatalf("%d observations, %d not run of %d: %v", len(s.obs), rep.NotRun, len(targets), s.outcomes())
	}
}

// lateCtx has a deadline but never reports it: Err stays nil and Done never
// closes. It is a run context whose timer has not fired yet when the probe's
// connection, which got the same deadline, times out, which is what a loaded
// machine does now and then.
type lateCtx struct {
	context.Context
	dl time.Time
}

func (c lateCtx) Deadline() (time.Time, bool) { return c.dl, true }
func (lateCtx) Done() <-chan struct{}         { return nil }
func (lateCtx) Err() error                    { return nil }

// TestAnAttemptEndedByTheDeadlineIsNotATimeout: the connection times out at
// the run's deadline before the context says so. That attempt was cut off by
// the deadline: no observation, counted as not run.
func TestAnAttemptEndedByTheDeadlineIsNotATimeout(t *testing.T) {
	l := silentServer(t)
	sc := testScope(scope.Target{Host: "127.0.0.1", Port: l.port()})
	sc.Policy.ConnectTimeoutSeconds = 15
	ctx := lateCtx{context.Background(), time.Now().Add(time.Second)}
	var s sink
	rep, _ := New(Options{Workers: 1}).Run(ctx, sc, s.emit)
	if l.conns.Load() == 0 {
		t.Log("the attempt did not start before the deadline, so only the check before it ran")
	}
	if len(s.obs) != 0 || rep.NotRun != 1 {
		t.Fatalf("%d observations, %d not run: %v", len(s.obs), rep.NotRun, s.outcomes())
	}
}
