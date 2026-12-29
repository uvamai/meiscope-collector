package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"time"

	"github.com/uvamai/meiscope-collector/internal/platform"
)

// healthEvery is how often the collector posts its health report. A variable
// for tests.
var healthEvery = 15 * time.Minute

// healthJitter is the fraction of healthEvery by which the wait is varied, up
// and down, so that collectors do not all report at once.
const healthJitter = 0.1

// healthMaxBytes is the size limit of a health report body (16 KiB).
const healthMaxBytes = 16 << 10

// healthReport is the body of POST /collector/v1/health. No field is free text:
// version is a build constant and the rest are fixed lists.
type healthReport struct {
	Version  string `json:"version"`
	Mode     string `json:"mode"`                // the collector's own mode: full, metadata_only or unknown
	Blocked  string `json:"blocked,omitempty"`   // why nothing is collected or sent; a fixed list
	CoreMode string `json:"core_mode,omitempty"` // the core's reported mode; a fixed list
}

// healthReport returns the report of the collector's state now.
func (rt *enrolledRuntime) healthReport() healthReport {
	st := rt.status()
	return healthReport{
		Version:  platform.Version,
		Mode:     st.Privacy.Mode,
		Blocked:  st.Blocked,
		CoreMode: st.Privacy.CoreMode,
	}
}

// healthOnce posts the report once. A refused collector is told apart by
// refusedByCore.
func (rt *enrolledRuntime) healthOnce(ctx context.Context) error {
	body, err := json.Marshal(rt.healthReport())
	if err != nil {
		return err
	}
	if len(body) > healthMaxBytes {
		return fmt.Errorf("the health report is %d bytes, more than %d", len(body), healthMaxBytes)
	}
	return rt.sub.Health(ctx, body)
}

// healthWait is healthEvery with up to healthJitter on either side.
func healthWait() time.Duration {
	f := 1 + healthJitter*(2*rand.Float64()-1) //nolint:gosec // G404: timing jitter, not a secret
	return time.Duration(float64(healthEvery) * f)
}

// healthLoop posts the health report until ctx ends or the core refuses this
// collector (a 401), in every state the core still accepts the collector: the
// report goes out also while nothing is collected or sent. The first report
// waits a full interval, so a service that is still settling makes no call.
func healthLoop(ctx context.Context, rt *enrolledRuntime) {
	for {
		if rt.clk.Sleep(ctx, healthWait()) != nil {
			return
		}
		if err := rt.healthOnce(ctx); err != nil && refusedByCore(err) {
			rt.log.Info("the health report stops with everything else: the core refuses this collector")
			return
		}
	}
}
