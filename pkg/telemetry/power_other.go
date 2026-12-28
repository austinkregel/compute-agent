//go:build !linux || android

package telemetry

// onBatteryImpl goes by the batteries' own word. Where they aren't read, on macOS, the machine
// counts as one that is plugged in.
func onBatteryImpl() bool {
	info, err := getBatteryInfo()
	if err != nil || info == nil {
		return false
	}
	emptied := false
	for _, battery := range info.Devices {
		switch battery.Status {
		case "charging", "full":
			return false
		case "discharging":
			emptied = true
		}
	}
	return emptied
}
