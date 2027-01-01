package vault

import (
	"time"
)

// bootClock tells the time as the count file keeps it. Tests replace it.
type bootClock interface {
	now() moment
}

// processStart is when this process began, with its monotonic reading.
var processStart = time.Now()

// wallClock is the clock where the machine has no boot id: the time of day
// between processes, the monotonic clock within one.
type wallClock struct{}

func (wallClock) now() moment {
	return moment{up: time.Duration(processStart.UnixNano()) + time.Since(processStart), wall: time.Now()}
}
