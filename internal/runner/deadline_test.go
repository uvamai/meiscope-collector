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
