package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privateranges"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// useLoopbackPrivateRanges points the internal allow list's private ranges at
// loopback for the rest of the test, so a test can use a loopback address as a
// private one without dialling a real private network. It is restored at the
// end of the test.
func useLoopbackPrivateRanges(t *testing.T) {
	t.Helper()
	privateranges.SetForTest([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	t.Cleanup(func() { privateranges.SetForTest(nil) })
}

// TestInternalAllowRefusalHasNoPerTargetLine: a refusal by the internal allow
// list produces no per-target line at any scan; the one summary line per order
// and version is all there is. (A refusal by the internal deny list keeps its
// per-target line, proven by TestInternalDenyLogsOneLinePerTarget.)
func TestInternalAllowRefusalHasNoPerTargetLine(t *testing.T) {
	useLoopbackPrivateRanges(t)
	sc := testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
		scope.Target{Host: "c.test", Port: 443},
	)
	resolver := denyResolver{
		"a.test": {netip.MustParseAddr("127.0.0.1")},
		"b.test": {netip.MustParseAddr("127.0.0.2")},
		"c.test": {netip.MustParseAddr("127.0.0.3")},
	}
	var buf bytes.Buffer
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(&buf, nil))})
	var s sink
	for range 3 {
		if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
			t.Fatal(err)
		}
	}
	text := buf.String()
	if n := strings.Count(text, "target not probed"); n != 0 {
		t.Fatalf("%d per-target lines for allow-refused targets, want none:\n%s", n, text)
	}
	if n := strings.Count(text, "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d summary lines after three runs of one version, want 1:\n%s", n, text)
	}
}

// TestAlwaysRefusedTargetKeepsItsLine: a target refused by the always-refused
// block still writes its per-target line, unlike an allow-list refusal.
func TestAlwaysRefusedTargetKeepsItsLine(t *testing.T) {
	sc := testScope(scope.Target{Host: "169.254.169.254", Port: 443})
	var buf bytes.Buffer
	var s sink
	rep, err := New(Options{Logger: slog.New(slog.NewTextHandler(&buf, nil))}).Run(context.Background(), sc, s.emit)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Attempts != 0 || rep.NotRun != 1 {
		t.Fatalf("report %+v, want no attempt and one not-run target", rep)
	}
	if n := strings.Count(buf.String(), "target not probed"); n != 1 {
		t.Fatalf("%d 'target not probed' lines for an always-refused target, want 1:\n%s", n, buf.String())
	}
}

// TestAlwaysRefusedLogsOneLinePerTarget: an always-refused address behind
// three server names writes one "target not probed" line with the count, not
// one line per server name.
func TestAlwaysRefusedLogsOneLinePerTarget(t *testing.T) {
	sc := testScope(scope.Target{Host: "169.254.169.254", Port: 443})
	sc.NamesByIP = map[string][]string{"169.254.169.254": {"a.example.test", "b.example.test", "c.example.test"}}
	var buf bytes.Buffer
	var s sink
	rep, err := New(Options{Logger: slog.New(slog.NewTextHandler(&buf, nil))}).Run(context.Background(), sc, s.emit)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Attempts != 0 || rep.NotRun != 3 {
		t.Fatalf("report %+v, want no attempt and three not-run targets", rep)
	}
	if n := strings.Count(buf.String(), "target not probed"); n != 1 {
		t.Fatalf("%d 'target not probed' lines, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "count=3") {
		t.Fatalf("the line does not give the count: %s", buf.String())
	}
}

// stopAtNthLookup resolves through next and cancels cancel on its nth call, so
// a run has already refused its first n-1 targets when it stops, and never
// refuses the rest. (Cancelling on the first call would stop before the first
// refusal was gathered.)
type stopAtNthLookup struct {
	next   denyResolver
	cancel context.CancelFunc
	n      int
	mu     sync.Mutex
	calls  int
}

func (r *stopAtNthLookup) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls++
	calls := r.calls
	r.mu.Unlock()
	if calls == r.n {
		r.cancel()
	}
	return r.next.LookupNetIP(ctx, network, host)
}

// TestInternalAllowUnfinishedScanOffersNoLine: a run that stops after its first
// refused target offers no line and says the scan did not finish; a later full
// scan of the SAME runner still offers the line for that target, because the
// stopped run told none of its addresses.
func TestInternalAllowUnfinishedScanOffersNoLine(t *testing.T) {
	useLoopbackPrivateRanges(t)
	sc := testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
		scope.Target{Host: "c.test", Port: 443},
	)
	answers := denyResolver{
		"a.test": {netip.MustParseAddr("127.0.0.1")},
		"b.test": {netip.MustParseAddr("127.0.0.2")},
		"c.test": {netip.MustParseAddr("127.0.0.3")},
	}
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	r := New(Options{Resolver: &stopAtNthLookup{next: answers, cancel: cancel, n: 2}, Logger: slog.New(slog.NewTextHandler(&buf, nil)), Workers: 1})
	var s sink
	if _, err := r.Run(ctx, sc, s.emit); !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped run ended with %v, want a cancelled run", err)
	}
	text := buf.String()
	if strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("a stopped run offered a line:\n%s", text)
	}
	if !strings.Contains(text, "the scan did not finish") {
		t.Fatalf("the stopped run does not say the scan did not finish:\n%s", text)
	}
	if !strings.Contains(text, "count=1") {
		t.Fatalf("the stopped run does not count the one refused address:\n%s", text)
	}

	// A later full run of the same runner that refuses only a.test still offers
	// the line with a.test: the stopped run told none of its addresses. (If a
	// stopped run marked its addresses as told, this run would offer nothing.)
	buf.Reset()
	r.o.Resolver = answers
	sc = testScope(scope.Target{Host: "a.test", Port: 443})
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "MEISCOPE_INTERNAL_ALLOW='127.0.0.1'") {
		t.Fatalf("the full run does not offer the line with a.test:\n%s", buf.String())
	}
}

// TestInternalAllowStoppedScanCountsAllRefusedAddresses: a scan that stops
// after refusing some addresses counts every address it refused, not only the
// one not offered yet, and offers no line and no replace phrase.
func TestInternalAllowStoppedScanCountsAllRefusedAddresses(t *testing.T) {
	useLoopbackPrivateRanges(t)
	answers := denyResolver{
		"a.test": {netip.MustParseAddr("127.0.0.1")},
		"b.test": {netip.MustParseAddr("127.0.0.2")},
		"c.test": {netip.MustParseAddr("127.0.0.3")},
	}
	var buf bytes.Buffer
	r := New(Options{Resolver: answers, Logger: slog.New(slog.NewTextHandler(&buf, nil)), Workers: 1})
	var s sink
	// A full scan refuses a.test first and offers its address.
	if _, err := r.Run(context.Background(), testScope(scope.Target{Host: "a.test", Port: 443}), s.emit); err != nil {
		t.Fatal(err)
	}
	// A stopped scan refuses a.test (already offered) and b.test (new), then
	// stops before c.test: it counts both refused addresses.
	buf.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	r.o.Resolver = &stopAtNthLookup{next: answers, cancel: cancel, n: 3}
	sc := testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
		scope.Target{Host: "c.test", Port: 443},
	)
	if _, err := r.Run(ctx, sc, s.emit); !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped run ended with %v, want a cancelled run", err)
	}
	text := buf.String()
	if !strings.Contains(text, "count=2") {
		t.Fatalf("the stopped run does not count both refused addresses:\n%s", text)
	}
	if strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("the stopped run offers a line:\n%s", text)
	}
	if strings.Contains(text, "this line replaces the one you have") {
		t.Fatalf("the stopped run says the line replaces the one you have, though no line is shown:\n%s", text)
	}
	if !strings.Contains(text, "the scan did not finish") {
		t.Fatalf("the stopped run does not say the scan did not finish:\n%s", text)
	}
}

// TestInternalAllowTellsANewAddress: when a name later resolves to a private
// address that was not offered yet, the run offers a line for the new address;
// a further scan with no new address says nothing.
func TestInternalAllowTellsANewAddress(t *testing.T) {
	useLoopbackPrivateRanges(t)
	sc := testScope(scope.Target{Host: "a.test", Port: 443})
	resolver := denyResolver{"a.test": {netip.MustParseAddr("127.0.0.1")}}
	var buf bytes.Buffer
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(&buf, nil))})
	var s sink
	run := func() {
		t.Helper()
		if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if n := strings.Count(buf.String(), "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("first run: %d summary lines, want 1:\n%s", n, buf.String())
	}
	// The name now resolves to a new private address: the run tells again.
	resolver["a.test"] = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	run()
	text := buf.String()
	if n := strings.Count(text, "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 2 {
		t.Fatalf("after a new address: %d summary lines, want 2:\n%s", n, text)
	}
	if !strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='127.0.0.2'") {
		t.Fatalf("the new address is not in the offered line:\n%s", text)
	}
	// A third run with the same address tells nothing new.
	run()
	if n := strings.Count(buf.String(), "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 2 {
		t.Fatalf("a third run with no new address told again:\n%s", buf.String())
	}
}

// TestInternalAllowMemoryIsBounded: the memory of which addresses were offered
// keeps at most maxToldKeys order-and-version keys, dropping the oldest.
func TestInternalAllowMemoryIsBounded(t *testing.T) {
	useLoopbackPrivateRanges(t)
	resolver := denyResolver{"a.test": {netip.MustParseAddr("127.0.0.1")}}
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	var s sink
	for i := range maxToldKeys + 10 {
		sc := testScope(scope.Target{Host: "a.test", Port: 443})
		sc.ID = fmt.Sprintf("scope-%d", i)
		if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	n := len(r.told)
	_, hasOldest := r.told[orderKey{id: "scope-0", version: 1}]
	_, hasNewest := r.told[orderKey{id: fmt.Sprintf("scope-%d", maxToldKeys+9), version: 1}]
	r.mu.Unlock()
	if n != maxToldKeys {
		t.Fatalf("the memory holds %d keys, want %d", n, maxToldKeys)
	}
	if hasOldest {
		t.Fatal("the oldest key is still remembered")
	}
	if !hasNewest {
		t.Fatal("the newest key was dropped")
	}
}

// TestInternalAllowDroppedOrderLosesItsAddressList: when the per-order memory
// drops its oldest order, it drops that order's address list too, so toldAddrSeq
// does not grow without bound while told stays fixed.
func TestInternalAllowDroppedOrderLosesItsAddressList(t *testing.T) {
	useLoopbackPrivateRanges(t)
	resolver := denyResolver{"a.test": {netip.MustParseAddr("127.0.0.1")}}
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	var s sink
	for i := range maxToldKeys + 1 {
		sc := testScope(scope.Target{Host: "a.test", Port: 443})
		sc.ID = fmt.Sprintf("scope-%d", i)
		if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	nTold := len(r.told)
	nAddrSeq := len(r.toldAddrSeq)
	_, hasOldest := r.toldAddrSeq[orderKey{id: "scope-0", version: 1}]
	r.mu.Unlock()
	if nTold != maxToldKeys {
		t.Fatalf("the memory holds %d keys, want %d", nTold, maxToldKeys)
	}
	if nAddrSeq != maxToldKeys {
		t.Fatalf("the address lists hold %d keys, want %d: a dropped order must lose its address list", nAddrSeq, maxToldKeys)
	}
	if hasOldest {
		t.Fatal("the oldest order's address list is still remembered")
	}
}

// TestInternalAllowReoffersAllRefusedAddresses: a later scan that refuses an
// address offered before, plus a new one, still counts and lists every address
// refused in that scan, not only the new one.
func TestInternalAllowReoffersAllRefusedAddresses(t *testing.T) {
	useLoopbackPrivateRanges(t)
	resolver := denyResolver{
		"a.test": {netip.MustParseAddr("127.0.0.1")},
		"b.test": {netip.MustParseAddr("127.0.0.2")},
		"c.test": {netip.MustParseAddr("127.0.0.3")},
	}
	var buf bytes.Buffer
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(&buf, nil))})
	var s sink
	// The first scan refuses a and b and offers the line with both.
	sc := testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
	)
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	// The second scan refuses a, b and c: the message counts all three and the
	// line holds all three, not only c.
	buf.Reset()
	sc = testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
		scope.Target{Host: "c.test", Port: 443},
	)
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, "count=3") {
		t.Fatalf("the second message does not count all three refused addresses:\n%s", text)
	}
	if !strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='127.0.0.1,127.0.0.2,127.0.0.3'") {
		t.Fatalf("the second message does not hold all three addresses:\n%s", text)
	}
}

// TestInternalAllowMemoryBoundedPerOrder: the memory of which addresses were
// offered keeps at most maxToldAddresses addresses per order and version,
// dropping the oldest.
func TestInternalAllowMemoryBoundedPerOrder(t *testing.T) {
	useLoopbackPrivateRanges(t)
	n := maxToldAddresses + 1
	addrs := make([]netip.Addr, n)
	for i := range n {
		addrs[i] = netip.AddrFrom4([4]byte{127, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	sc := testScope(scope.Target{Host: "many.test", Port: 443})
	resolver := denyResolver{"many.test": addrs}
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	var s sink
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	key := orderKey{id: sc.ID, version: sc.Version}
	r.mu.Lock()
	nTold := len(r.told[key])
	_, hasOldest := r.told[key][addrs[0]]
	_, hasNewest := r.told[key][addrs[n-1]]
	r.mu.Unlock()
	if nTold != maxToldAddresses {
		t.Fatalf("the memory holds %d addresses, want %d", nTold, maxToldAddresses)
	}
	if hasOldest {
		t.Fatal("the oldest address is still remembered")
	}
	if !hasNewest {
		t.Fatal("the newest address was dropped")
	}
}

// TestInternalAllowMemoryBoundIs1024 pins the per-order bound at 1024: the
// number is written out (not read from maxToldAddresses) so a change to the
// bound fails this test instead of silently moving.
func TestInternalAllowMemoryBoundIs1024(t *testing.T) {
	useLoopbackPrivateRanges(t)
	const bound = 1024
	n := bound + 1
	addrs := make([]netip.Addr, n)
	for i := range n {
		addrs[i] = netip.AddrFrom4([4]byte{127, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	sc := testScope(scope.Target{Host: "many.test", Port: 443})
	resolver := denyResolver{"many.test": addrs}
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	var s sink
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	key := orderKey{id: sc.ID, version: sc.Version}
	r.mu.Lock()
	nTold := len(r.told[key])
	_, hasOldest := r.told[key][addrs[0]]
	_, hasNewest := r.told[key][addrs[n-1]]
	r.mu.Unlock()
	if nTold != bound {
		t.Fatalf("the memory holds %d addresses, want %d", nTold, bound)
	}
	if hasOldest {
		t.Fatal("the oldest address is still remembered")
	}
	if !hasNewest {
		t.Fatal("the newest address was dropped")
	}
}

// TestTouchToldMakesAnOrderNewest: telling an order again moves it to the
// newest end of the order, so the bound drops some other, older order first.
func TestTouchToldMakesAnOrderNewest(t *testing.T) {
	r := New(Options{})
	a := orderKey{id: "a", version: 1}
	b := orderKey{id: "b", version: 1}
	r.mu.Lock()
	r.touchTold(a)
	r.touchTold(b)
	r.touchTold(a) // a told again: it must move to the newest end
	got := append([]orderKey(nil), r.toldSeq...)
	r.mu.Unlock()
	want := []orderKey{b, a}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("toldSeq = %v, want %v: telling an order again must make it the newest", got, want)
	}
}
