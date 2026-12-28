package app

import (
	"errors"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/internal/kiosk"
	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/identity"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

// CheckConfig is what --check-config runs before a self-update installs a
// release, so it must refuse every config New refuses, with New's error. The
// cases cover each subsystem refusal New makes. Some of these values pass
// config.Validate (an unparseable serverUrl, durations that overflow when
// converted), so only the subsystem's own check refuses them; the others are
// also refused by config.Validate, which a file-based start reaches first.
func TestCheckConfig_RefusesWhatNewRefusesWithItsError(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"allowlist mode", func(c *config.Config) { c.Admin.AllowlistMode = "authoritative" }, `admin.allowlistMode: "authoritative"`},
		{"admin max concurrent", func(c *config.Config) { c.Admin.MaxConcurrent = 0 }, "admin: admin.maxConcurrent must be greater than 0"},
		{"admin allowlist entry", func(c *config.Config) { c.Admin.Allowed = []string{`echo "x`} }, "admin: admin.allowedCommands[0]"},
		{"admin trusted signer", func(c *config.Config) { c.Admin.TrustedSigners = []string{"not a key"} }, "admin: admin.trustedSigners[0] is not a minisign public key"},
		{"transport server URL", func(c *config.Config) { c.ServerURL = "wss://[::1" }, "transport: parse server URL:"},
		{"transport socket path", func(c *config.Config) { c.Transport.Path = "" }, "transport: transport.path must not be empty"},
		{"transport heartbeat overflow", func(c *config.Config) { c.HeartbeatIntervalSec = 9223372037 }, "transport: heartbeatIntervalSec must be greater than 0, got -"},
		{"transport pong timeout", func(c *config.Config) { c.PongTimeoutSec = 0 }, "transport: pongTimeoutSec must be greater than 0"},
		{"transport clock skew", func(c *config.Config) { c.Transport.MaxClockSkewSec = 0 }, "transport: transport.maxClockSkewSec must be greater than 0"},
		{"telemetry stats interval", func(c *config.Config) { c.StatsIntervalSec = 0 }, "telemetry: statsIntervalSec must be greater than 0"},
		{"telemetry stats interval overflow", func(c *config.Config) { c.StatsIntervalSec = 9223372037 }, "telemetry: statsIntervalSec must be greater than 0, got -"},
		{"telemetry battery interval", func(c *config.Config) { c.StatsIntervalBatterySec = -1 }, "telemetry: statsIntervalBatterySec must not be negative"},
		{"telemetry battery interval overflow", func(c *config.Config) { c.StatsIntervalBatterySec = 9223372037 }, "telemetry: statsIntervalBatterySec must not be negative, got -"},
		{"no secret and no key", func(c *config.Config) { c.AuthToken = "" }, "transport: auth token or the machine's key is required"},
		{"telemetry scan interval", func(c *config.Config) { c.Alerts.ScanIntervalSec = 0 }, "telemetry: alerts.scanIntervalSec must be greater than 0"},
		{"telemetry OHM port", func(c *config.Config) { c.OpenHardwareMonitorPort = 0 }, "telemetry: openHardwareMonitorPort must be a port number"},
		{"telemetry update check unset", func(c *config.Config) { c.UpdateCheckEnabled = nil }, "telemetry: updateCheckEnabled must be set"},
		{"telemetry update interval overflow", func(c *config.Config) { c.UpdateCheckIntervalHours = 2562048 }, "telemetry: updateCheckIntervalHours must be greater than 0, got -"},
		{"sysalerts max alerts", func(c *config.Config) { c.Alerts.MaxAlerts = 0 }, "telemetry: alerts.maxAlerts must be greater than 0"},
		{"sysalerts lookback", func(c *config.Config) { c.Alerts.LookbackHours = 0 }, "telemetry: alerts.lookbackHours must be greater than 0"},
		{"kiosk kind", func(c *config.Config) { c.Kiosk.Enabled, c.Kiosk.DefaultKind = true, "" }, "kiosk.defaultKind"},
		{"kiosk layout", func(c *config.Config) { c.Kiosk.Enabled, c.Kiosk.DefaultLayout = true, "" }, "kiosk.defaultLayout must not be empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testutil.Config(t)
			cfg.Alerts.Enabled = false
			tc.mutate(cfg)

			checkErr := CheckConfig(cfg)
			agent, newErr := New(cfg, "", log)

			if newErr == nil || agent != nil {
				t.Fatalf("New accepted the config (err %v); the case does not test a refusal", newErr)
			}
			if !strings.Contains(newErr.Error(), tc.want) {
				t.Fatalf("New error = %q, want one containing %q", newErr, tc.want)
			}
			if checkErr == nil {
				t.Fatalf("CheckConfig accepted a config New refuses with %q", newErr)
			}
			if checkErr.Error() != newErr.Error() {
				t.Fatalf("CheckConfig error = %q, New error = %q; want the same", checkErr, newErr)
			}
		})
	}
}

// New starts without the kiosk or direct mode when they cannot start, so
// CheckConfig must accept those configs too: refusing them would stop a
// release from installing on a machine it would run on.
func TestCheckConfig_AcceptsWhatNewStartsWithout(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"direct mode misconfigured", func(c *config.Config) { c.DirectMode.Enabled = true; c.DirectMode.ListenAddr = "" }},
		{"kiosk cannot start", func(c *config.Config) { c.Kiosk.Enabled = true }},
		{"a kiosk setting that reporting mode never uses", func(c *config.Config) {
			c.Mode, c.Kiosk.Enabled, c.Kiosk.DefaultKind = config.ModeReporting, true, ""
		}},
		{"the machine's own key and no secret", func(c *config.Config) {
			c.AuthToken, c.Identity = "", &identity.Identity{Name: c.ClientID, Stage: identity.StageRegistered}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := newKiosk
			t.Cleanup(func() { newKiosk = orig })
			newKiosk = func(kiosk.Config, *logging.Logger, kiosk.StatusFunc, string) (kiosk.Manager, error) {
				return nil, errors.New("gtk: cannot open display")
			}
			cfg := testutil.Config(t)
			cfg.Alerts.Enabled = false
			tc.mutate(cfg)

			if _, err := New(cfg, "", log); err != nil {
				t.Fatalf("New refused the config: %v; the case does not test what New starts without", err)
			}
			if err := CheckConfig(cfg); err != nil {
				t.Fatalf("CheckConfig refused a config New starts on: %v", err)
			}
		})
	}
}
