package vault

import (
	"bytes"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"time"
)

// systemClock reads the boot id and the time since the start of the machine.
// Both are readable by the packaged service. If one of them cannot be read,
// the clock of other systems is used.
type systemClock struct{}

func (systemClock) now() moment {
	m, ok := linuxMoment()
	if !ok {
		return wallClock{}.now()
	}
	return m
}

func linuxMoment() (moment, bool) {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return moment{}, false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(string(bytes.TrimSpace(id)), "-", ""))
	if err != nil || len(raw) != 16 {
		return moment{}, false
	}
	up, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return moment{}, false
	}
	f := strings.Fields(string(up))
	if len(f) == 0 {
		return moment{}, false
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil || sec < 0 {
		return moment{}, false
	}
	m := moment{up: time.Duration(sec * float64(time.Second)), wall: time.Now()}
	copy(m.boot[:], raw)
	return m, true
}
