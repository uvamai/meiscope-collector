package runner

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

type offClock struct{ off time.Duration }

func (c offClock) Now() time.Time { return time.Now().Add(c.off).UTC() }
func (c offClock) Sleep(ctx context.Context, d time.Duration) error {
	return clock.System{}.Sleep(ctx, d)
}

// TestWindowClosesWhileWaitingForSlot: the window closes while a scan waits
// for a free connection slot; no connection starts after it closed.
func TestWindowClosesWhileWaitingForSlot(t *testing.T) {
	end := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	c := offClock{off: end.Add(-3 * time.Second).Sub(time.Now())}
	var mu sync.Mutex
	late, all := 0, 0
	var last time.Duration
	var ts []scope.Target
	for range 12 {
		l := listen(t, func(cn net.Conn) {
			mu.Lock()
			all++
			if d := c.Now().Sub(end); d > 0 {
				late++
				last = max(last, d)
			}
			mu.Unlock()
			_, _ = io.Copy(io.Discard, cn)
		})
		ts = append(ts, scope.Target{Host: "127.0.0.1", Port: l.port()})
	}
	sc := testScope(ts...)
	sc.Policy.RatePer24, sc.Policy.Burst, sc.Policy.ConnectTimeoutSeconds = 10, 10, 2
	sc.Policy.Windows = []scope.Window{{Start: "09:00", End: "17:00"}}
	rep, err := New(Options{Clock: c}).Run(context.Background(), sc, func(submit.Observation) {})
	t.Logf("%+v %v", rep, err)
	if late > 0 {
		t.Errorf("%d of %d connections start after the window closed, the last %v late", late, all, last)
	}
}

// TestOneAddressDoesNotTakeAllSlots: two open connections to one address must
// not keep every other address from getting a slot.
func TestOneAddressDoesNotTakeAllSlots(t *testing.T) {
	s := NewSharedPacer(clock.System{})
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.1.1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range 16 {
		go func() { _ = s.Acquire(ctx, a) }()
	}
	time.Sleep(100 * time.Millisecond)
	c2, cc := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cc()
	if err := s.Acquire(c2, b); err != nil {
		t.Errorf("2 connections open to one address, 14 waiting: another address gets no slot (%v)", err)
	}
}
