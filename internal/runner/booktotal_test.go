package runner

import (
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
)

// TestTotalGateSmallerSpacing (C1): two starts keep the smaller of their
// spacings apart. A scan beside a search start waits only the collector's
// 1/10 s (a slow search never holds scans back), and a second search start
// keeps the search's own 1 s from the first, not 1 s from the scan.
func TestTotalGateSmallerSpacing(t *testing.T) {
	t0 := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	s := NewSharedPacer(clock.NewFake(t0))
	const scan, search = 100 * time.Millisecond, time.Second
	if at := s.bookTotal(t0, t0, search); !at.Equal(t0) {
		t.Fatalf("first search start at %v, want %v", at.Sub(t0), 0)
	}
	if at := s.bookTotal(t0, t0, scan); at.Sub(t0) != 100*time.Millisecond {
		t.Fatalf("scan beside a search start waits %v, want 100ms", at.Sub(t0))
	}
	if at := s.bookTotal(t0, t0, search); at.Sub(t0) != time.Second {
		t.Fatalf("second search start at %v, want 1s after the first", at.Sub(t0))
	}
	// A scan asked for between them lands 1/10 s after the scan before it.
	if at := s.bookTotal(t0, t0.Add(150*time.Millisecond), scan); at.Sub(t0) != 200*time.Millisecond {
		t.Fatalf("second scan at %v, want 200ms", at.Sub(t0))
	}
	// Every two starts are at least 1/10 s apart.
	for i := 1; i < len(s.starts); i++ {
		if d := s.starts[i].at.Sub(s.starts[i-1].at); d < scan {
			t.Fatalf("starts %d and %d are %v apart", i-1, i, d)
		}
	}
}
