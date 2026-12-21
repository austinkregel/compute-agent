package app

import (
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

// A setting a subsystem cannot use stops New, naming the key. Each of these
// was replaced by a default inside the subsystem before, and New succeeded.
// The kiosk settings are checked whether or not this binary has a kiosk.
func TestNew_RefusesSettingsASubsystemCannotUse(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"heartbeat", func(c *config.Config) { c.HeartbeatIntervalSec = 0 }, "heartbeatIntervalSec must be greater than 0"},
		{"pong timeout", func(c *config.Config) { c.PongTimeoutSec = 0 }, "pongTimeoutSec must be greater than 0"},
		{"clock skew", func(c *config.Config) { c.Transport.MaxClockSkewSec = 0 }, "transport.maxClockSkewSec must be greater than 0"},
		{"socket path", func(c *config.Config) { c.Transport.Path = "" }, "transport.path must not be empty"},
		{"stats interval", func(c *config.Config) { c.StatsIntervalSec = 0 }, "statsIntervalSec must be greater than 0"},
		{"max concurrent", func(c *config.Config) { c.Admin.MaxConcurrent = 0 }, "admin.maxConcurrent must be greater than 0"},
		{"allowlist entry", func(c *config.Config) { c.Admin.Allowed = []string{`echo "x`} }, "admin.allowedCommands[0]"},
		{"kiosk kind", func(c *config.Config) { c.Kiosk.Enabled, c.Kiosk.DefaultKind = true, "" }, "kiosk.defaultKind"},
		{"kiosk layout", func(c *config.Config) { c.Kiosk.Enabled, c.Kiosk.DefaultLayout = true, "" }, "kiosk.defaultLayout must not be empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testutil.Config(t)
			cfg.Alerts.Enabled = false
			tc.mutate(cfg)
			agent, err := New(cfg, "", log)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %v, want one containing %q", err, tc.want)
			}
			if agent != nil {
				t.Fatal("New returned an agent along with the error")
			}
		})
	}
}
