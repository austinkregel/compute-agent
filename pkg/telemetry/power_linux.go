//go:build linux && !android

package telemetry

import (
	"os"
	"path/filepath"
)

func onBatteryImpl() bool { return onBatteryIn("/sys/class/power_supply") }

// onBatteryIn tells whether a battery of the machine is being emptied and no charger is
// connected. The batteries of mice, headsets and the like don't count.
func onBatteryIn(root string) bool {
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	emptied := false
	for _, entry := range entries {
		dir := filepath.Join(root, entry.Name())
		if scope, _ := readTrimmed(filepath.Join(dir, "scope")); scope == "Device" {
			continue
		}
		kind, _ := readTrimmed(filepath.Join(dir, "type"))
		if isBatteryDevice(dir, entry.Name(), kind) {
			status, _ := readTrimmed(filepath.Join(dir, "status"))
			emptied = emptied || normalizeBatteryStatus(status) == "discharging"
			continue
		}
		if online, err := readInt64(filepath.Join(dir, "online")); err == nil && online > 0 {
			return false
		}
	}
	return emptied
}
