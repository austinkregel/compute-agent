package app

import (
	"context"

	"github.com/austinkregel/compute-agent/internal/directserver"
	"github.com/austinkregel/compute-agent/internal/kiosk"
	"github.com/austinkregel/compute-agent/pkg/capability"
	"github.com/austinkregel/compute-agent/pkg/telemetry"
	"github.com/austinkregel/compute-agent/pkg/telephony"
)

// batteryCap adapts telemetry's build-tag-gated battery probe. There's no
// config flag — battery presence is purely a runtime fact, but batterySupported (see telemetry.BatterySupported) now lets it
// distinguish "unsupported platform" from "supported but no battery" instead
// of both collapsing to the same nil.
type batteryCap struct{}

func (batteryCap) Name() string  { return "battery" }
func (batteryCap) Dynamic() bool { return true } // hot-plug / charge-state changes

func (batteryCap) Probe(ctx context.Context) capability.Info {
	if !telemetry.BatterySupported() {
		return capability.Info{State: capability.StateUnavailable, Detail: "unsupported platform"}
	}
	bi, err := telemetry.CollectBattery()
	switch {
	case err != nil:
		return capability.Info{State: capability.StateUnavailable, Detail: err.Error()}
	case bi == nil || len(bi.Devices) == 0:
		return capability.Info{State: capability.StateUnavailable, Detail: "no battery devices"}
	default:
		return capability.Info{State: capability.StateEnabled, Meta: map[string]any{"devices": len(bi.Devices)}}
	}
}

// thermalCap adapts telemetry's cross-platform sensor probe. See
// telemetry.CollectThermalSample's doc comment for what it does and doesn't
// cover relative to the full telemetry tick.
type thermalCap struct{}

func (thermalCap) Name() string  { return "thermal" }
func (thermalCap) Dynamic() bool { return true }

func (thermalCap) Probe(ctx context.Context) capability.Info {
	sensors, err := telemetry.CollectThermalSample()
	switch {
	case len(sensors) > 0:
		return capability.Info{State: capability.StateEnabled, Meta: map[string]any{"sensors": len(sensors)}}
	case err != nil:
		return capability.Info{State: capability.StateUnavailable, Detail: err.Error()}
	default:
		return capability.Info{State: capability.StateUnavailable, Detail: "no thermal sensors detected"}
	}
}

// kioskCap wraps the existing compile-time (build-tag) kiosk availability
// constant plus its runtime running-state, reusing the same tri-state that
// emitVariantStatus already computes for the `variant_status` message:
// enabled by config but failed to start -> unavailable with the error; not
// compiled in -> unavailable; compiled in but not running -> available;
// actively running -> enabled.
type kioskCap struct {
	enabled  bool          // kiosk.enabled
	mgr      kiosk.Manager // nil until agent.New starts the kiosk subsystem
	startErr error         // why agent.New could not start it, when enabled
}

func (kioskCap) Name() string  { return "kiosk" }
func (kioskCap) Dynamic() bool { return true } // running state can change at runtime

func (k kioskCap) Probe(ctx context.Context) capability.Info {
	if k.enabled && k.startErr != nil {
		return capability.Info{State: capability.StateUnavailable, Detail: k.startErr.Error()}
	}
	if !kiosk.IsAvailable() {
		return capability.Info{State: capability.StateUnavailable, Detail: "not compiled with kiosk support"}
	}
	if k.mgr == nil || !k.mgr.Status().Running {
		return capability.Info{State: capability.StateAvailable, Detail: "kiosk mode not active"}
	}
	return capability.Info{State: capability.StateEnabled}
}

// directCap wraps the direct-mode (P2P) inbound listener: disabled by
// config -> unavailable; enabled but failed validation/startup ->
// unavailable with the error; running -> enabled, mirroring what's already
// advertised via stats.direct.
type directCap struct {
	enabled  bool
	server   *directserver.Server // nil if disabled or failed to start
	startErr error
}

func (directCap) Name() string  { return "direct" }
func (directCap) Dynamic() bool { return true }

func (d directCap) Probe(ctx context.Context) capability.Info {
	if !d.enabled {
		return capability.Info{State: capability.StateUnavailable, Detail: "disabled by config"}
	}
	if d.server == nil {
		detail := "misconfigured"
		if d.startErr != nil {
			detail = d.startErr.Error()
		}
		return capability.Info{State: capability.StateUnavailable, Detail: detail}
	}
	if _, err := d.server.Advert(); err != nil {
		return capability.Info{State: capability.StateUnavailable, Detail: err.Error()}
	}
	return capability.Info{State: capability.StateEnabled}
}

// telephonyCap wraps the telephony.Manager's connection state to the Android
// companion app. Only ever StateEnabled on a phone-class agent with the
// companion app installed, paired, and running — dispatch enforcement (see
// transport.commandCapability) relies on this to fail-closed refuse sms_*/
// call_* commands on every other agent.
type telephonyCap struct {
	enabled bool
	mgr     *telephony.Manager
}

func (telephonyCap) Name() string  { return "telephony" }
func (telephonyCap) Dynamic() bool { return true } // companion connection can drop/reconnect

func (t telephonyCap) Probe(ctx context.Context) capability.Info {
	if !t.enabled || t.mgr == nil {
		return capability.Info{State: capability.StateUnavailable, Detail: "disabled by config"}
	}
	if !t.mgr.Connected() {
		return capability.Info{State: capability.StateUnavailable, Detail: "companion app not connected"}
	}
	return capability.Info{State: capability.StateEnabled, Features: []string{"sms"}}
}

// fileCap advertises what the agent can do with parts of files: read them (range)
// and change them (patch).
type fileCap struct{}

func (fileCap) Name() string  { return "file" }
func (fileCap) Dynamic() bool { return false }

func (fileCap) Probe(ctx context.Context) capability.Info {
	return capability.Info{State: capability.StateEnabled, Features: []string{"range", "patch"}}
}

// reportedCaps are the ones that only tell something about the machine. The others are for
// commands or for connections to it.
var reportedCaps = map[string]bool{"battery": true, "thermal": true, "sunshine": true}

// onlyReported leaves a machine that only reports its reportedCaps.
func onlyReported(c capability.Capability) capability.Capability {
	if reportedCaps[c.Name()] {
		return c
	}
	return reportingOnlyCap{name: c.Name()}
}

// reportingOnlyCap takes the place of what a machine that only reports doesn't do.
type reportingOnlyCap struct{ name string }

func (r reportingOnlyCap) Name() string { return r.name }
func (reportingOnlyCap) Dynamic() bool  { return false }

func (reportingOnlyCap) Probe(context.Context) capability.Info {
	return capability.Info{State: capability.StateUnavailable, Detail: "this machine only reports (mode: reporting)"}
}

// loginCap tells whether a terminal can be opened on the system's login program, so that a
// client never asks an agent that would open its own shell instead.
type loginCap struct {
	available    func() error
	passwordless []string
}

func (loginCap) Name() string  { return "login" }
func (loginCap) Dynamic() bool { return false }

func (l loginCap) Probe(ctx context.Context) capability.Info {
	if err := l.available(); err != nil {
		return capability.Info{State: capability.StateUnavailable, Detail: err.Error()}
	}
	info := capability.Info{State: capability.StateEnabled, Features: []string{"attach", "list"}}
	if len(l.passwordless) > 0 {
		// So that a client doesn't tell people to expect a question for the password.
		info.Meta = map[string]any{"passwordless": l.passwordless}
	}
	return info
}
