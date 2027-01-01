package search

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privateranges"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// countingListener accepts on a loopback port and counts every connection.
type countingListener struct {
	ln      net.Listener
	accepts atomic.Int64
}

func listenCounting(t *testing.T) *countingListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &countingListener{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.accepts.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return c
}

func (c *countingListener) port() int { return c.ln.Addr().(*net.TCPAddr).Port }

// loopbackPrivate makes loopback count as a private range for this test, so the
// internal allow list applies to 127.0.0.1 as it would to a real private
// network.
func loopbackPrivate(t *testing.T) {
	t.Helper()
	privateranges.SetForTest([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	t.Cleanup(func() { privateranges.SetForTest(nil) })
}

func wiredRunner(t *testing.T, deny, allow string, port int) (*Runner, *obsSink) {
	t.Helper()
	o := runner.Options{}
	if deny != "" {
		d, err := probe.ParseDeny(deny)
		if err != nil {
			t.Fatal(err)
		}
		o.Deny = d
	}
	if allow != "" {
		a, err := probe.ParseInternalAllow(allow)
		if err != nil {
			t.Fatal(err)
		}
		o.InternalAllow = a
	}
	rr := runner.New(o)
	d := rr.SearchDialer(2 * time.Second)
	sink := &obsSink{}
	addrs := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	sr, err := NewGuarded(Options{
		Clock:        clock.System{},
		MaxPerSecond: 10,
		Policy:       scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 2},
		Pacing:       d.Pacer(),
		Emit:         sink.emit,
	}, d, fixedSecret(), addrs, []int{port})
	if err != nil {
		t.Fatal(err)
	}
	return sr, sink
}

// TestWiredSearchDeniedAddressIsNeverDialled (M5): an address inside the
// internal allow list but on the internal deny list is never dialled by a
// wired search. The control run without the deny line dials it once, so the
// listener does count connections.
func TestWiredSearchDeniedAddressIsNeverDialled(t *testing.T) {
	loopbackPrivate(t)
	ctx := context.Background()

	ln := listenCounting(t)
	r, sink := wiredRunner(t, "127.0.0.1/32", "127.0.0.0/8", ln.port())
	addrs := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	_, rep, err := r.Run(ctx, State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // let the accept loop count a late connection
	if n := ln.accepts.Load(); n != 0 {
		t.Fatalf("a denied address was dialled %d times, want 0", n)
	}
	if rep.Refused != 1 || len(sink.obs) != 0 {
		t.Fatalf("refused %d, observations %d; want 1 refused and nothing sent", rep.Refused, len(sink.obs))
	}

	ctl := listenCounting(t)
	r2, sink2 := wiredRunner(t, "", "127.0.0.0/8", ctl.port())
	if _, _, err := r2.Run(ctx, State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := ctl.accepts.Load(); n != 1 {
		t.Fatalf("control: the allowed address was dialled %d times, want 1", n)
	}
	if len(sink2.obs) != 1 || sink2.obs[0].Origin != submit.OriginSearch {
		t.Fatalf("control: %d observations (%+v), want 1 with origin search", len(sink2.obs), sink2.obs)
	}
}

// TestWiredSearchOutsideAllowIsNeverDialled (M5): a private address that is not
// on the internal allow list is refused before any dial.
func TestWiredSearchOutsideAllowIsNeverDialled(t *testing.T) {
	loopbackPrivate(t)
	ln := listenCounting(t)
	r, _ := wiredRunner(t, "", "127.0.0.2/32", ln.port())
	addrs := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	_, rep, err := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := ln.accepts.Load(); n != 0 || rep.Refused != 1 {
		t.Fatalf("dials %d, refused %d; want 0 dials and 1 refused", n, rep.Refused)
	}
}

// TestWiredSearchAlwaysRefusedClass (M5): an always-refused address (cloud
// metadata) is refused by the guarded probe, whatever the lines say.
func TestWiredSearchAlwaysRefusedClass(t *testing.T) {
	rr := runner.New(runner.Options{})
	d := rr.SearchDialer(time.Second)
	res, err := d.Probe(context.Background(), netip.MustParseAddr("169.254.169.254"), 80, func(context.Context, netip.Addr) error {
		t.Fatal("the pacer was asked for an always-refused address")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Refused || res.Outcome != "" {
		t.Fatalf("result %+v, want refused with no outcome", res)
	}
}

// TestNewGuardedRefuses (M5): the wiring refuses a missing pacer, a pacer that
// is not the one ordinary scans use, a probe function beside the guarded probe,
// a dialer not built by the runner, and nowhere to send results.
func TestNewGuardedRefuses(t *testing.T) {
	rr := runner.New(runner.Options{})
	d := rr.SearchDialer(time.Second)
	good := func() Options {
		return Options{Clock: clock.System{}, MaxPerSecond: 1, Policy: scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 1}, Pacing: d.Pacer(), Emit: func(submit.Observation) error { return nil }}
	}
	addrs := []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	if _, err := NewGuarded(good(), d, fixedSecret(), addrs, []int{443}); err != nil {
		t.Fatalf("a correct wiring was refused: %v", err)
	}
	cases := map[string]struct {
		o Options
		d *runner.SearchDialer
	}{
		"no pacer":      {func() Options { o := good(); o.Pacing = nil; return o }(), d},
		"another pacer": {func() Options { o := good(); o.Pacing = runner.NewSharedPacer(clock.System{}); return o }(), d},
		"foreign probe": {func() Options {
			o := good()
			o.Probe = func(context.Context, netip.Addr, int) ProbeOutcome { return ProbeOutcome{} }
			return o
		}(), d},
		"zero dialer":     {good(), &runner.SearchDialer{}},
		"nil dialer":      {good(), nil},
		"no timeout":      {good(), rr.SearchDialer(0)},
		"nowhere to send": {func() Options { o := good(); o.Emit = nil; return o }(), d},
	}
	for name, c := range cases {
		if _, err := NewGuarded(c.o, c.d, fixedSecret(), addrs, []int{443}); !errors.Is(err, ErrUnguarded) {
			t.Errorf("%s: err %v, want ErrUnguarded", name, err)
		}
	}
}

// TestWiredSearchObeysRunnerPause (M5): a pause of the collector's runner
// stops a wired search before any dial.
func TestWiredSearchObeysRunnerPause(t *testing.T) {
	loopbackPrivate(t)
	ln := listenCounting(t)
	rr := runner.New(runner.Options{InternalAllow: mustAllow(t, "127.0.0.0/8")})
	d := rr.SearchDialer(time.Second)
	sink := &obsSink{}
	addrs := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	r, err := NewGuarded(Options{Clock: clock.System{}, MaxPerSecond: 10, Policy: scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 1}, Pacing: d.Pacer(), Emit: sink.emit}, d, fixedSecret(), addrs, []int{ln.port()})
	if err != nil {
		t.Fatal(err)
	}
	rr.Pause()
	_, rep, _ := r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	time.Sleep(100 * time.Millisecond)
	if n := ln.accepts.Load(); n != 0 || rep.Attempts != 0 {
		t.Fatalf("dials %d, attempts %d while paused; want none", n, rep.Attempts)
	}
}

func mustAllow(t *testing.T, s string) *probe.InternalAllow {
	t.Helper()
	a, err := probe.ParseInternalAllow(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestWiredSearchPauseClosesOpenConnection (S-R2, I7): a pause of the
// collector's runner closes a search connection that is already open. The
// listener accepts and never answers the TLS handshake; the connection timeout
// is 5 s, and the pause must close it within 1 s.
func TestWiredSearchPauseClosesOpenConnection(t *testing.T) {
	loopbackPrivate(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted, closed := make(chan struct{}, 1), make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		accepted <- struct{}{}
		_, _ = io.Copy(io.Discard, conn) // returns when the collector closes its side
		closed <- struct{}{}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	rr := runner.New(runner.Options{InternalAllow: mustAllow(t, "127.0.0.0/8")})
	d := rr.SearchDialer(5 * time.Second)
	addrs := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	r, err := NewGuarded(Options{Clock: clock.System{}, MaxPerSecond: 10, Policy: scope.ScanPolicy{RatePer24: 1, Burst: 1, ConnectTimeoutSeconds: 5}, Pacing: d.Pacer(), Emit: (&obsSink{}).emit}, d, fixedSecret(), addrs, []int{port})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = r.Run(context.Background(), State{Secret: fixedSecret(), Addresses: addrs, TrialPassed: true})
	}()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("the search did not connect")
	}
	paused := time.Now()
	rr.Pause()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("the open search connection was not closed within 1 s of the pause")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("the search piece did not end within 1 s of the pause")
	}
	t.Logf("closed %v after the pause", time.Since(paused))
}
