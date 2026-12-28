//go:build linux && !android

package telemetry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func put(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSuspendStats(t *testing.T) {
	dir := t.TempDir()
	if got := suspendStatsIn(dir); got != nil {
		t.Errorf("without files: %+v", got)
	}
	show := func() string { raw, _ := json.Marshal(suspendStatsIn(dir)); return string(raw) }
	put(t, dir, map[string]string{"success": "7", "fail": "2"})
	if got := show(); got != `{"count":7,"failed":2}` {
		t.Errorf("got %s", got)
	}
	put(t, dir, map[string]string{"last_hw_sleep": "0", "total_hw_sleep": "123456789012"})
	if got := show(); got != `{"count":7,"failed":2,"lastHardwareSleepUs":0,"totalHardwareSleepUs":123456789012}` {
		t.Errorf("got %s", got)
	}
}

func TestSleptSoFar(t *testing.T) {
	a, ok := sleptSoFarImpl()
	if !ok || a < 0 {
		t.Fatalf("got %v, %v", a, ok)
	}
	time.Sleep(300 * time.Millisecond)
	if b, _ := sleptSoFarImpl(); (b - a).Abs() >= shortestSleep {
		t.Errorf("%v of sleep while awake", b-a)
	}
}

func TestOnBattery(t *testing.T) {
	battery := func(status string) map[string]string { return map[string]string{"type": "Battery", "status": status} }
	mouse := map[string]string{"type": "Battery", "scope": "Device", "status": "Discharging"}
	for name, test := range map[string]struct {
		supplies map[string]map[string]string
		want     bool
	}{
		"nothing":          {nil, false},
		"unplugged":        {map[string]map[string]string{"BAT1": battery("Discharging"), "ACAD": {"type": "Mains", "online": "0"}}, true},
		"plugged in":       {map[string]map[string]string{"BAT1": battery("Charging"), "ACAD": {"type": "Mains", "online": "1"}}, false},
		"held at 80%":      {map[string]map[string]string{"BAT1": battery("Not charging")}, false},
		"a weak charger":   {map[string]map[string]string{"BAT1": battery("Discharging"), "usbc": {"type": "USB", "online": "1"}}, false},
		"a desktop, mouse": {map[string]map[string]string{"hidpp_battery_0": mouse}, false},
	} {
		root := t.TempDir()
		for supply, files := range test.supplies {
			put(t, filepath.Join(root, supply), files)
		}
		if got := onBatteryIn(root); got != test.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
