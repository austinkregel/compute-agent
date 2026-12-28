package telemetry

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
)

// at runs a pace by a made-up clock, waking when it asks to, and gives the seconds it sends at.
func at(p *pace, start time.Time, until time.Duration, power func(sec int) bool) []int {
	was := onBattery
	defer func() { onBattery = was }()
	now := start
	onBattery = func() bool { return power(int(now.Sub(start) / time.Second)) }
	p.see(now)
	var sent []int
	for {
		now = now.Add(max(p.wait(now), time.Millisecond))
		if now.Sub(start) > until {
			return sent
		}
		if p.due(now) {
			sent = append(sent, int(now.Sub(start)/time.Second))
		}
	}
}

func TestPace(t *testing.T) {
	start := time.Now()
	for name, test := range map[string]struct {
		mains, battery int
		until          int
		power          func(int) bool
		want           []int
	}{
		"one interval":  {60, 0, 200, func(int) bool { t.Error("looked at the battery"); return true }, []int{60, 120, 180}},
		"on battery":    {60, 300, 700, func(int) bool { return true }, []int{300, 600}},
		"plugged in":    {60, 300, 400, func(s int) bool { return s < 130 }, []int{180, 240, 300, 360}},
		"unplugged":     {60, 300, 700, func(s int) bool { return s >= 130 }, []int{60, 120, 420}},
		"often on both": {60, 20, 130, func(s int) bool { return s >= 65 }, []int{60, 80, 100, 120}},
	} {
		p := newPace(time.Duration(test.mains)*time.Second, time.Duration(test.battery)*time.Second, start)
		got := at(p, start, time.Duration(test.until)*time.Second, test.power)
		gotRaw, _ := json.Marshal(got)
		wantRaw, _ := json.Marshal(test.want)
		if string(gotRaw) != string(wantRaw) {
			t.Errorf("%s: sent at %s, want %s", name, gotRaw, wantRaw)
		}
	}
}

type lockedEmitter struct {
	mu    sync.Mutex
	stats []StatsSample
}

func (e *lockedEmitter) Emit(_ string, payload any) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stats = append(e.stats, payload.(map[string]any)["data"].(StatsSample))
	return nil
}

func (e *lockedEmitter) all() []StatsSample {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]StatsSample(nil), e.stats...)
}

func TestStatsRightAfterWaking(t *testing.T) {
	wasSlept, wasRead := sleptSoFar, readSuspendStats
	defer func() { sleptSoFar, readSuspendStats = wasSlept, wasRead }()
	var mu sync.Mutex
	slept := time.Hour // before the agent started
	sleptSoFar = func() (time.Duration, bool) { mu.Lock(); defer mu.Unlock(); return slept, true }
	readSuspendStats = func() *SleepStats { return &SleepStats{Count: 3, Failed: 1} }

	log, _ := logging.New(logging.Options{Level: "error"})
	emitter := &lockedEmitter{}
	cfg := config.Defaults()
	cfg.StatsIntervalSec = 3600
	pub, err := NewPublisher(&cfg, log, emitter)
	if err != nil {
		t.Fatal(err)
	}
	pub.SharedSecretPresent = func() bool { return true }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = pub.Run(ctx) }()
	defer func() { cancel(); <-done }()

	time.Sleep(100 * time.Millisecond)
	pub.EmitNow()
	first := emitter.all()
	if len(first) != 1 || first[0].Sleep == nil || first[0].Sleep.LastSleptUs != 0 || !first[0].SharedSecretPresent {
		t.Fatalf("before any sleep: %+v", first)
	}
	raw, _ := json.Marshal(first[0].Sleep)
	if string(raw) != `{"count":3,"failed":1}` {
		t.Errorf("unknown things aren't left out: %s", raw)
	}
	mu.Lock()
	slept += 90 * time.Second
	mu.Unlock()
	for end := time.Now().Add(lookForWakeEvery + 5*time.Second); len(emitter.all()) < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no stats after waking")
		}
	}
	if got := emitter.all()[1].Sleep.LastSleptUs; got != 90_000_000 {
		t.Errorf("slept %d", got)
	}
}
