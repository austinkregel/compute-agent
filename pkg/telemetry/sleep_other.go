//go:build !linux

package telemetry

import "time"

func sleptSoFarImpl() (time.Duration, bool) { return 0, false }

func readSuspendStatsImpl() *SleepStats { return nil }
