//go:build linux

package telemetry

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// sleptSoFarImpl is how long the machine has slept since it started: CLOCK_BOOTTIME goes on
// meanwhile, and CLOCK_MONOTONIC doesn't.
func sleptSoFarImpl() (time.Duration, bool) {
	var most time.Duration
	// An interruption between the two clocks makes it look shorter than it was, so the longest
	// of a few looks is right.
	for range 3 {
		var boot, mono unix.Timespec
		if unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono) != nil {
			return 0, false
		}
		most = max(most, time.Duration(boot.Nano()-mono.Nano()))
	}
	return most, true
}

func readSuspendStatsImpl() *SleepStats { return suspendStatsIn("/sys/power/suspend_stats") }

func suspendStatsIn(dir string) *SleepStats {
	read := func(name string) *int64 {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil
		}
		value, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			return nil
		}
		return &value
	}
	count, failed := read("success"), read("fail")
	if count == nil || failed == nil {
		return nil
	}
	return &SleepStats{Count: *count, Failed: *failed,
		LastHardwareSleepUs: read("last_hw_sleep"), TotalHardwareSleepUs: read("total_hw_sleep")}
}
