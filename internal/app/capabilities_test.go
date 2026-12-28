package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/internal/kiosk"
	"github.com/austinkregel/compute-agent/pkg/capability"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/telemetry"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

func TestBatteryCap_Name(t *testing.T) {
	var bc batteryCap
	if bc.Name() != "battery" {
		t.Error("unexpected capability name")
	}
	if !bc.Dynamic() {
		t.Error("battery capability should be re-probed each tick")
	}
	// Probe() itself is platform-dependent (build-tagged battery_*.go); just
	// verify it never panics and always returns a valid state.
	info := bc.Probe(context.Background())
	switch info.State {
	case capability.StateEnabled, capability.StateUnavailable:
	default:
		t.Errorf("unexpected state %q", info.State)
	}
}

func TestThermalCap_Name(t *testing.T) {
	var tc thermalCap
	if tc.Name() != "thermal" {
		t.Error("unexpected capability name")
	}
	info := tc.Probe(context.Background())
	switch info.State {
	case capability.StateEnabled, capability.StateUnavailable:
	default:
		t.Errorf("unexpected state %q", info.State)
	}
}

func TestKioskCap_Probe(t *testing.T) {
	t.Run("nil manager reports available or unavailable, never enabled", func(t *testing.T) {
		info := kioskCap{mgr: nil}.Probe(context.Background())
		if info.State == capability.StateEnabled {
			t.Error("kiosk should never report enabled with no manager running")
		}
	})

	t.Run("enabled but failed to start surfaces the start error", func(t *testing.T) {
		info := kioskCap{enabled: true, startErr: errors.New("no display")}.Probe(context.Background())
		if info.State != capability.StateUnavailable || info.Detail != "no display" {
			t.Errorf("got %+v, want unavailable with detail %q", info, "no display")
		}
	})

	if !kiosk.IsAvailable() {
		// This test binary is built without CGO/kiosk support (the repo's
		// standard `make test` / CGO_ENABLED=0 path), so kioskCap must report
		// unavailable regardless of manager state.
		info := kioskCap{mgr: nil}.Probe(context.Background())
		if info.State != capability.StateUnavailable {
			t.Errorf("state = %q, want unavailable when not compiled with kiosk support", info.State)
		}
	}
}

func TestDirectCap_Probe(t *testing.T) {
	t.Run("disabled by config", func(t *testing.T) {
		info := directCap{enabled: false}.Probe(context.Background())
		if info.State != capability.StateUnavailable {
			t.Errorf("state = %q, want unavailable", info.State)
		}
		if info.Detail != "disabled by config" {
			t.Errorf("detail = %q, want %q", info.Detail, "disabled by config")
		}
	})

	t.Run("enabled but failed to start surfaces the start error", func(t *testing.T) {
		info := directCap{enabled: true, server: nil, startErr: errors.New("boom")}.Probe(context.Background())
		if info.State != capability.StateUnavailable {
			t.Errorf("state = %q, want unavailable", info.State)
		}
		if info.Detail != "boom" {
			t.Errorf("detail = %q, want %q", info.Detail, "boom")
		}
	})

	t.Run("enabled but misconfigured with no error recorded", func(t *testing.T) {
		info := directCap{enabled: true, server: nil}.Probe(context.Background())
		if info.Detail != "misconfigured" {
			t.Errorf("detail = %q, want %q", info.Detail, "misconfigured")
		}
	})
}

func TestFileCap_Probe(t *testing.T) {
	var fc fileCap
	if fc.Name() != "file" {
		t.Errorf("name = %q, want %q", fc.Name(), "file")
	}
	if fc.Dynamic() {
		t.Error("file capability is static, should not be re-probed each tick")
	}
	info := fc.Probe(context.Background())
	if info.State != capability.StateEnabled {
		t.Errorf("state = %q, want enabled", info.State)
	}
	for _, want := range []string{"range", "patch"} {
		if !slices.Contains(info.Features, want) {
			t.Errorf("features = %v, want to include %q", info.Features, want)
		}
	}
}

func TestLoginCap_Probe(t *testing.T) {
	info := loginCap{available: func() error { return errors.New("not root") }}.Probe(context.Background())
	if info.State != capability.StateUnavailable || info.Detail != "not root" {
		t.Errorf("got %+v", info)
	}
	info = loginCap{available: func() error { return nil }}.Probe(context.Background())
	if info.State != capability.StateEnabled || info.Meta != nil {
		t.Errorf("got %+v", info)
	}
	info = loginCap{available: func() error { return nil }, passwordless: []string{"root"}}.Probe(context.Background())
	if got, _ := info.Meta["passwordless"].([]string); len(got) != 1 || got[0] != "root" {
		t.Errorf("got %+v", info)
	}
}

// kiosk.enabled on a kiosk that cannot start was a log line only, and the
// kiosk capability said "not compiled with kiosk support" or "kiosk mode not
// active" whether or not the config asked for one. Now the reason it could not
// start is the capability's detail, in the stats the control plane receives,
// as direct mode's is: for a build without a kiosk, and for kiosk.New failing.
func TestNew_KioskThatCannotStartIsReportedOnItsCapability(t *testing.T) {
	for _, startErr := range []error{kiosk.ErrWebViewUnavailable, errors.New("gtk: cannot open display")} {
		t.Run(startErr.Error(), func(t *testing.T) {
			orig := newKiosk
			t.Cleanup(func() { newKiosk = orig })
			newKiosk = func(kiosk.Config, *logging.Logger, kiosk.StatusFunc, string) (kiosk.Manager, error) {
				return nil, startErr
			}
			cfg := testutil.Config(t)
			cfg.Kiosk.Enabled = true
			log, _ := logging.New(logging.Options{Level: "error"})
			agent := mustNewAgent(t, cfg, log)
			rec := &recordingEmitter{}
			pub, err := telemetry.NewPublisher(cfg, log, rec)
			if err != nil {
				t.Fatal(err)
			}
			pub.Capabilities = func() map[string]capability.Info { return agent.caps.Snapshot() }
			pub.EmitNow()
			raw, err := json.Marshal(rec.last())
			if err != nil {
				t.Fatal(err)
			}
			var stats struct {
				Data struct {
					Capabilities map[string]capability.Info `json:"capabilities"`
				} `json:"data"`
			}
			if err := json.Unmarshal(raw, &stats); err != nil {
				t.Fatal(err)
			}
			got := stats.Data.Capabilities["kiosk"]
			want := "kiosk.enabled is on but the kiosk could not start: " + startErr.Error()
			if got.State != capability.StateUnavailable || got.Detail != want {
				t.Fatalf("kiosk capability as sent = %+v, want unavailable with detail %q", got, want)
			}
			if agent.kiosk != nil {
				t.Fatal("a kiosk manager was kept after it could not start")
			}
		})
	}
}

// With kiosk.enabled off the capability says what this build can do, and
// carries no start error.
func TestNew_KioskOffReportsNoStartError(t *testing.T) {
	cfg := testutil.Config(t)
	log, _ := logging.New(logging.Options{Level: "error"})
	agent := mustNewAgent(t, cfg, log)
	got := agent.caps.Snapshot()["kiosk"]
	if strings.Contains(got.Detail, "could not start") {
		t.Fatalf("kiosk capability = %+v with kiosk.enabled off", got)
	}
}
