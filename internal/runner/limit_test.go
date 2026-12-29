package runner

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/scope"
)

// holdServer accepts and holds each connection open for d, then closes it,
// before the probe's timeout would. The connection is counted open when it is
// accepted, and the open counter is dropped just before the close, so it never
// includes a connection the client has already finished with.
func holdServer(t *testing.T, d time.Duration) *listener {
	t.Helper()
	return listen(t, func(net.Conn) { time.Sleep(d) })
}

// The number of simultaneously open connections is bounded by the worker
// count, no matter how many targets are listed: every worker probes one
// target at a time, so at most K connections are open at once.
func TestOpenConnectionsNeverExceedWorkers(t *testing.T) {
	const workers = 6
	const targets = 24

	var servers []*listener
	var tgts []scope.Target
	for range targets {
		l := holdServer(t, 500*time.Millisecond)
		servers = append(servers, l)
		tgts = append(tgts, scope.Target{Host: "127.0.0.1", Port: l.port()})
	}
	sum := func(f func(*listener) int32) (n int32) {
		for _, l := range servers {
			n += f(l)
		}
		return n
	}
	conns := func() int32 { return sum(func(l *listener) int32 { return l.conns.Load() }) }
	open := func() int32 {
		for {
			before := conns()
			o := sum(func(l *listener) int32 { return l.open.Load() })
			if conns() == before {
				return o
			}
			// A connection was accepted while the counters were summed, so
			// the sample mixes two moments and may overcount: take it again.
		}
	}

	sc := testScope(tgts...)
	sc.Policy.Burst = targets // let every worker dial at once; the worker count is the only limit
	sc.Policy.ConnectTimeoutSeconds = 2

	// Sample the open count while the run proceeds and keep the maximum.
	var maxOpen atomic.Int32
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if o := open(); o > maxOpen.Load() {
					maxOpen.Store(o)
				}
			}
		}
	}()

	var s sink
	rep, err := New(Options{Workers: workers}).Run(context.Background(), sc, s.emit)
	close(stop)
	wg.Wait()

	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if got := maxOpen.Load(); got > workers {
		t.Fatalf("max open connections %d exceeds workers %d", got, workers)
	}
	if got := maxOpen.Load(); got < 2 {
		t.Fatalf("max open connections %d: connections never overlapped", got)
	}
	if got := conns(); got != targets {
		t.Fatalf("probed %d targets, want %d", got, targets)
	}
	if rep.Attempts != targets || rep.NotRun != 0 {
		t.Fatalf("report %+v, want %d attempts and 0 not run", rep, targets)
	}
}

// Cancelling the context of Run (the program ending) must stop the run like
// Pause does: every open connection closes and nothing new is dialled after.
func TestRunCancelClosesConnections(t *testing.T) {
	var servers []*listener
	var targets []scope.Target
	for range 20 {
		l := silentServer(t)
		servers = append(servers, l)
		targets = append(targets, scope.Target{Host: "127.0.0.1", Port: l.port()})
	}
	sum := func(f func(*listener) int32) (n int32) {
		for _, l := range servers {
			n += f(l)
		}
		return n
	}
	open := func() int32 { return sum(func(l *listener) int32 { return l.open.Load() }) }
	conns := func() int32 { return sum(func(l *listener) int32 { return l.conns.Load() }) }

	sc := testScope(targets...)
	sc.Policy.ConnectTimeoutSeconds = 15
	sc.Policy.RatePer24 = 0.5 // slow, so most attempts are still queued
	sc.Policy.Burst = 4

	ctx, cancel := context.WithCancel(context.Background())
	r := New(Options{Workers: 8})
	done := make(chan error, 1)
	var s sink
	go func() { _, err := r.Run(ctx, sc, s.emit); done <- err }()

	deadline := time.Now().Add(5 * time.Second)
	for open() < maxPerHost && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if open() == 0 {
		t.Fatal("no connection opened")
	}
	// Only the per-host cap may have dialled so far: every target is on one
	// address, so the cap holds the rest back.
	if got := conns(); got != maxPerHost {
		t.Fatalf("before cancel: %d connections, want %d (the per-host cap)", got, maxPerHost)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run ended with %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not end the run in 10 s")
	}
	// Nothing new may have been dialled by the time the run returned.
	if got := conns(); got != maxPerHost {
		t.Fatalf("at cancel: %d connections, want %d", got, maxPerHost)
	}
	deadline = time.Now().Add(2 * time.Second)
	for open() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if open() != 0 {
		t.Fatalf("%d connections still open after cancel", open())
	}
	// Wait past the pacer's next dial, due 2 s after the start: a queue that
	// goes on dialling after Run returned would not be seen before then.
	time.Sleep(2500 * time.Millisecond)
	if after := conns(); after != maxPerHost {
		t.Fatalf("connections after cancel: %d, want %d", after, maxPerHost)
	}
}
