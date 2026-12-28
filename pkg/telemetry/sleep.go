package telemetry

import (
	"sync"
	"time"
)

// SleepStats says how the machine sleeps (suspend), since it started. Linux only.
type SleepStats struct {
	Count  int64 `json:"count"`
	Failed int64 `json:"failed"`
	// How long the hardware was in its deepest state, the last time and in all. Only some
	// machines and kernels tell.
	LastHardwareSleepUs  *int64 `json:"lastHardwareSleepUs,omitempty"`
	TotalHardwareSleepUs *int64 `json:"totalHardwareSleepUs,omitempty"`
	// LastSleptUs is how long the last sleep was that the agent ran through.
	LastSleptUs int64 `json:"lastSleptUs,omitempty"`
}

// shortestSleep is more than reading two clocks after one another can take to be apart.
const shortestSleep = 200 * time.Millisecond

// sleepWatch notices when the machine slept.
type sleepWatch struct {
	mu     sync.Mutex
	begun  bool
	so     time.Duration // slept since the machine started, when last looked
	lastly time.Duration // the last sleep; 0 is unknown
}

// woke tells whether the machine slept since it was called last.
func (w *sleepWatch) woke() bool {
	so, known := sleptSoFar()
	if !known {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	slept := so - w.so
	if w.begun && slept < shortestSleep {
		return false
	}
	first := !w.begun
	w.begun, w.so = true, so
	if first {
		return false
	}
	w.lastly = slept
	return true
}

func (w *sleepWatch) stats() *SleepStats {
	stats := readSuspendStats()
	if stats == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	stats.LastSleptUs = w.lastly.Microseconds()
	return stats
}
