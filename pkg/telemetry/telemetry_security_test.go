package telemetry

import (
	"strings"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
	"github.com/austinkregel/compute-agent/pkg/transport"
)

type noopEmitter struct{}

func (noopEmitter) Emit(string, any) error { return nil }

// testConfig is the default config with the given stats interval. Alert
// scanning is off: these tests are not about the host's system logs.
func testConfig(t *testing.T, statsIntervalSec int) *config.Config {
	t.Helper()
	cfg := testutil.Config(t)
	cfg.StatsIntervalSec = statsIntervalSec
	cfg.Alerts.Enabled = false
	return cfg
}

func mustPublisher(t *testing.T, cfg *config.Config, log *logging.Logger, emitter transport.Emitter) *Publisher {
	t.Helper()
	pub, err := NewPublisher(cfg, log, emitter)
	if err != nil {
		t.Fatalf("NewPublisher: %v", err)
	}
	return pub
}

// Each of these was replaced by a default where it was read (statsIntervalSec
// by 60, alerts.scanIntervalSec by 300, updateCheckIntervalHours by 12,
// openHardwareMonitorPort by 8085, a nil config by an empty one, an unset
// updateCheckEnabled by true). Now NewPublisher refuses it, naming the key.
func TestNewPublisher_RefusesValuesItCannotUse(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"zero stats interval", func(c *config.Config) { c.StatsIntervalSec = 0 }, "statsIntervalSec must be greater than 0, got 0"},
		{"negative stats interval", func(c *config.Config) { c.StatsIntervalSec = -1 }, "statsIntervalSec must be greater than 0, got -1"},
		// Positive in seconds, negative once a time.Duration: Run's ticker
		// panicked on it after the agent had started.
		{"stats interval overflowing a duration", func(c *config.Config) { c.StatsIntervalSec = 9223372037 }, "statsIntervalSec must be greater than 0, got -"},
		{"zero alert scan interval", func(c *config.Config) { c.Alerts.ScanIntervalSec = 0 }, "alerts.scanIntervalSec must be greater than 0, got 0"},
		{"zero update interval", func(c *config.Config) { c.UpdateCheckIntervalHours = 0 }, "updateCheckIntervalHours must be greater than 0"},
		{"unset update checks", func(c *config.Config) { c.UpdateCheckEnabled = nil }, "updateCheckEnabled must be set"},
		{"zero OHM port", func(c *config.Config) { c.OpenHardwareMonitorPort = 0 }, "openHardwareMonitorPort must be a port number (1-65535), got 0"},
		{"zero max alerts", func(c *config.Config) { c.Alerts.MaxAlerts = 0 }, "alerts.maxAlerts must be greater than 0, got 0"},
		{"zero lookback", func(c *config.Config) { c.Alerts.LookbackHours = 0 }, "alerts.lookbackHours must be greater than 0, got 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t, 60)
			tc.mutate(cfg)
			pub, err := NewPublisher(cfg, log, noopEmitter{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewPublisher error = %v, want one containing %q", err, tc.want)
			}
			if pub != nil {
				t.Fatal("NewPublisher returned a publisher along with the error")
			}
			// --check-config refuses through CheckConfig what a start
			// refuses through NewPublisher.
			if checkErr := CheckConfig(cfg); checkErr == nil || checkErr.Error() != err.Error() {
				t.Fatalf("CheckConfig error = %v, NewPublisher error = %v; want the same", checkErr, err)
			}
		})
	}
	t.Run("nil config", func(t *testing.T) {
		if _, err := NewPublisher(nil, log, noopEmitter{}); err == nil || !strings.Contains(err.Error(), "config is required") {
			t.Fatalf("NewPublisher(nil) error = %v, want config is required", err)
		}
	})
}

// With update checks off, their interval is not read.
func TestNewPublisher_UpdateIntervalUnreadWhenChecksAreOff(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testConfig(t, 60)
	off := false
	cfg.UpdateCheckEnabled = &off
	cfg.UpdateCheckIntervalHours = 0
	pub := mustPublisher(t, cfg, log, noopEmitter{})
	if pub.updates != nil {
		t.Fatal("update checker built with update checks off")
	}
}

func TestNewUpdateChecker_RefusesANonPositiveInterval(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Hour} {
		if c, err := NewUpdateChecker(d); err == nil || c != nil || !strings.Contains(err.Error(), "updateCheckIntervalHours") {
			t.Fatalf("NewUpdateChecker(%s) = %v, %v; want an error naming updateCheckIntervalHours", d, c, err)
		}
	}
	c, err := NewUpdateChecker(3 * time.Hour)
	if err != nil || c.interval != 3*time.Hour {
		t.Fatalf("NewUpdateChecker(3h) = %+v, %v", c, err)
	}
}

// alerts.scanIntervalSec decides when a sample rescans the system logs; it is
// read as written, not replaced by 5 minutes.
func TestGetAlertsCached_RescansOnTheConfiguredInterval(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testConfig(t, 60)
	cfg.Alerts.ScanIntervalSec = 1
	pub := mustPublisher(t, cfg, log, noopEmitter{})

	pub.getAlertsCached()
	first := pub.lastAlertsScan
	pub.alertsMu.Lock()
	pub.lastAlertsScan = first.Add(-1500 * time.Millisecond)
	pub.alertsMu.Unlock()
	pub.getAlertsCached()
	if !pub.lastAlertsScan.After(first) {
		t.Fatal("no rescan 1.5s after the last scan with alerts.scanIntervalSec = 1")
	}
}
