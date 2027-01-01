package search

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestSearchCancelClosesOpenConnection: cancelling the run's context closes the
// connection the search has open and no new dial happens after Run returns.
// The search probes one address at a time, so at most one connection is open.
func TestSearchCancelClosesOpenConnection(t *testing.T) {
	l := newAcceptListener(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	addrs := addrsN(8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := newRunner(Options{
		Clock:        clock.System{},
		Pacing:       runner.NewSharedPacer(clock.System{}),
		MaxPerSecond: 1, // one pacer step is one second
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 5},
		Probe: func(pctx context.Context, _ netip.Addr, _ int) ProbeOutcome {
			d := net.Dialer{}
			c, err := d.DialContext(pctx, "tcp", l.addr())
			if err != nil {
				return ProbeOutcome{Outcome: submit.OutcomeTimeout}
			}
			defer func() { _ = c.Close() }()
			<-pctx.Done() // hold the connection open until the run is cancelled
			return ProbeOutcome{Outcome: submit.OutcomeTimeout}
		},
		Emit: (&obsSink{}).emit,
	}, fixedSecret(), addrs, []int{443})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = r.Run(ctx, State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	}()

	deadline := time.Now().Add(10 * time.Second)
	for l.openN() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if l.openN() == 0 {
		t.Fatal("no connection opened")
	}
	before := l.acceptsN()
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not end the run")
	}
	// The open connection closes within one pacer step (one second).
	deadline = time.Now().Add(time.Second)
	for l.openN() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if l.openN() != 0 {
		t.Fatalf("%d connections still open one pacer step after cancel", l.openN())
	}
	// Wait past the next due dial and check nothing new was dialled.
	time.Sleep(1500 * time.Millisecond)
	if after := l.acceptsN(); after != before {
		t.Fatalf("connections after cancel: %d, want %d", after, before)
	}
}

// TestSearchPauseStopsNewDial: a pause reached mid-run ends the run and no new
// dial happens after Run returns, even after the next due dial has passed.
func TestSearchPauseStopsNewDial(t *testing.T) {
	l := newAcceptListener(t, nil)
	addrs := addrsN(16)
	var paused atomic.Bool
	r := newRunner(Options{
		Clock:        clock.System{},
		Pacing:       runner.NewSharedPacer(clock.System{}),
		MaxPerSecond: 1,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 5},
		Probe:        func(ctx context.Context, _ netip.Addr, _ int) ProbeOutcome { return l.dialOnce(ctx) },
		Emit:         (&obsSink{}).emit,
		Paused:       paused.Load,
	}, fixedSecret(), addrs, []int{443})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	}()

	deadline := time.Now().Add(10 * time.Second)
	for l.acceptsN() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if l.acceptsN() == 0 {
		t.Fatal("no connection opened")
	}
	paused.Store(true)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("pause did not end the run")
	}
	before := l.acceptsN()
	time.Sleep(1500 * time.Millisecond) // past the next due dial
	if after := l.acceptsN(); after != before {
		t.Fatalf("connections after pause: %d, want %d", after, before)
	}
}
