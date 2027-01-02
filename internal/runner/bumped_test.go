package runner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/scope"
)

// TestReleaseOfABumpedBooking: a start that the total gate pushed out, and
// whose wait then ended without a connection, gives back its network slot
// in full, the push included, and its total start. Given back only in part,
// the next target in that network would wait for a start that never came.
func TestReleaseOfABumpedBooking(t *testing.T) {
	t0 := time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)
	s := NewSharedPacer(clock.NewFake(t0))
	s.bookTotal(t0, t0, time.Second) // a search start holds the total gate for 1 s
	p := newPacerShared(s, scope.ScanPolicy{RatePer24: 10, Burst: 1}, func() bool { return false }, 1)
	a := netip.MustParseAddr("192.0.2.10")

	wait, booked, tBooked := p.reserveBoth(a)
	if wait != time.Second {
		t.Fatalf("the total gate should push the start to 1s, it waits %v", wait)
	}
	if got := s.nets[NetworkOf(a)].tat; !got.After(t0.Add(time.Second)) {
		t.Fatalf("the network slot was not moved to the pushed start: %v", got.Sub(t0))
	}
	p.release(a, booked)
	p.releaseTotal(tBooked)

	if got := s.nets[NetworkOf(a)].tat; !got.Equal(t0) {
		t.Errorf("after the release the network slot is at %v, want 0s (as before the booking)", got.Sub(t0))
	}
	if len(s.starts) != 1 {
		t.Errorf("%d total starts after the release, want only the search start", len(s.starts))
	}
}
