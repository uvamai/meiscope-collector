package probe

import (
	"net"
	"os"
	"testing"
	"time"
)

// TestNoRouteBarrier proves the no-route sandbox works: a deliberate dial to a
// non-loopback address must fail inside it. It is skipped outside the sandbox
// (the barrier script sets MEISCOPE_NO_ROUTE=1), so a plain test run never
// dials anything but loopback.
func TestNoRouteBarrier(t *testing.T) {
	if os.Getenv("MEISCOPE_NO_ROUTE") != "1" {
		t.Skip("set MEISCOPE_NO_ROUTE=1 and run under the no-route barrier (scripts/no-route.sh)")
	}
	c, err := net.DialTimeout("tcp", "1.1.1.1:443", 5*time.Second)
	if err == nil {
		_ = c.Close()
		t.Fatal("reached 1.1.1.1:443: the no-route barrier is not in place")
	}
	t.Logf("barrier held: dial to 1.1.1.1:443 failed: %v", err)
}
