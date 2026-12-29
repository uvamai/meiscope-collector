package runner

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// Two ordinary runs at once, all targets on one address.
func TestMiraOrdinaryRunsPerHost(t *testing.T) {
	var ls []*listener
	mkScope := func(id string) *scope.Scope {
		var ts []scope.Target
		for range 12 {
			l := silentServer(t)
			ls = append(ls, l)
			ts = append(ts, scope.Target{Host: "127.0.0.1", Port: l.port()})
		}
		sc := testScope(ts...)
		sc.ID = id
		sc.Policy.RatePer24, sc.Policy.Burst, sc.Policy.CanaryPercent = 1000, 1000, 100
		sc.Policy.ConnectTimeoutSeconds = 4
		return sc
	}
	a, b := mkScope("a"), mkScope("b")
	r := New(Options{})
	var wg sync.WaitGroup
	for _, sc := range []*scope.Scope{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := r.Run(context.Background(), sc, func(submit.Observation) {})
			t.Logf("%s %+v %v", sc.ID, rep, err)
		}()
	}
	most := int32(0)
	for range 80 {
		time.Sleep(50 * time.Millisecond)
		n := int32(0)
		for _, l := range ls {
			n += l.open.Load()
		}
		most = max(most, n)
	}
	wg.Wait()
	if most > maxPerHost {
		t.Fatalf("ordinary scans: %d connections open at once to one address (cap %d per address, %d in total)", most, maxPerHost, maxOpenConnections)
	}
}
