package app

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/deviceauth"
	"github.com/austinkregel/compute-agent/pkg/identity"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
	"github.com/austinkregel/compute-agent/pkg/transport"
)

const testSecret = "the-shared-secret"

// machine is a folder with a config, and the agent that runs from it.
type machine struct {
	t    *testing.T
	dir  string
	stop func()
}

func newMachine(t *testing.T, plane *testutil.ControlPlane, extra string) *machine {
	t.Helper()
	m := &machine{t: t, dir: t.TempDir(), stop: func() {}}
	m.write(fmt.Sprintf(`{
  "somethingUnknown": {"b": 1, "a": [2, 3]},
  "authToken": %q,
  "clientId": "box",
  "serverUrl": %q, %s
  "docker": {"enabled": false}, "alerts": {"enabled": false}, "updateCheckEnabled": false,
  "logging": {"file": %q, "level": "debug"}
}
`, testSecret, plane.URL, extra, filepath.Join(m.dir, "agent.log")))
	t.Cleanup(func() { m.stop() })
	return m
}

func (m *machine) path(name string) string { return filepath.Join(m.dir, name) }
func (m *machine) write(text string) {
	m.t.Helper()
	if err := os.WriteFile(m.path("agent-config.json"), []byte(text), 0o600); err != nil {
		m.t.Fatal(err)
	}
}
func (m *machine) read(name string) string {
	raw, err := os.ReadFile(m.path(name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		m.t.Fatal(err)
	}
	return string(raw)
}
func (m *machine) load() *config.Config {
	m.t.Helper()
	cfg, err := config.Load(m.path("agent-config.json"))
	if err != nil {
		m.t.Fatal(err)
	}
	return cfg
}
func (m *machine) identity() *identity.Identity {
	m.t.Helper()
	id, err := identity.Load(m.path("identity.json"))
	if err != nil {
		m.t.Fatal(err)
	}
	return id
}

// start runs the agent until stop.
func (m *machine) start() *Agent {
	m.t.Helper()
	cfg := m.load()
	log, err := logging.New(logging.Options{File: cfg.Logging.FilePath, Level: "debug"})
	if err != nil {
		m.t.Fatal(err)
	}
	agent, err := New(cfg, m.path("agent-config.json"), log)
	if err != nil {
		m.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = agent.Run(ctx) }()
	m.stop = func() { cancel(); <-done; log.Sync(); m.stop = func() {} }
	return agent
}

func (m *machine) state() string {
	s, _ := identity.LoadState(m.path("state.json"))
	return s.State
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("it never came to this: %s", what)
}

func count(list []string, what string) int {
	n := 0
	for _, s := range list {
		if s == what {
			n++
		}
	}
	return n
}

// migrated checks where every way through the migration has to end.
func (m *machine) migrated(plane *testutil.ControlPlane) {
	m.t.Helper()
	eventually(m.t, "connected with the key", func() bool { return slices.Contains(plane.Connections(), "key") })
	eventually(m.t, "the secret is gone from the config", func() bool { return !strings.Contains(m.read("agent-config.json"), "authToken") })
	eventually(m.t, "state.json says pending", func() bool { return m.state() == deviceauth.StatePending })
	id := m.identity()
	if id.Stage != identity.StageRegistered || !id.ServerKey.Equal(plane.Key.Public()) {
		m.t.Errorf("identity after the migration: %+v", id)
	}
	if known := plane.Machine("box"); known == nil || !known.Key.Equal(id.Public()) {
		m.t.Error("the server has another key than the machine")
	}
	if !strings.Contains(m.read("agent-config.json"), `"somethingUnknown": {"b": 1, "a": [2, 3]}`) {
		m.t.Errorf("the config lost something:\n%s", m.read("agent-config.json"))
	}
	secretUses := count(plane.Connections(), "secret") + count(plane.Connections(), "secret refused")
	m.stop()
	m.start()
	before := count(plane.Connections(), "key")
	eventually(m.t, "connected with the key after a restart", func() bool { return count(plane.Connections(), "key") > before })
	if now := count(plane.Connections(), "secret") + count(plane.Connections(), "secret refused"); now != secretUses {
		m.t.Error("the shared secret was used again")
	}
}

func TestMigration(t *testing.T) {
	plane := testutil.NewControlPlane(testSecret)
	defer plane.Close()
	m := newMachine(t, plane, "")
	m.start()
	m.migrated(plane)
	number := deviceauth.CheckNumber(m.identity().Public(), plane.Key.Public().(ed25519.PublicKey), plane.Machine("box").Nonce)
	if got := m.identity().CheckNumber(); got != number {
		t.Errorf("check number %q, the server has %q", got, number)
	}
	if n := strings.Count(m.read("agent.log"), `"checkNumber":"`+number+`"`); n != 2 {
		t.Errorf("the check number is logged %d times for two starts", n)
	}
	eventually(t, "stats while pending", func() bool { return len(plane.Messages("stats")) > 0 })
	if raw := plane.Messages("stats"); strings.Contains(string(raw[len(raw)-1]), "sharedSecretPresent") {
		t.Error("the stats say that the secret is still there")
	}
}

// The agent is stopped, or the connection lost, at each step.
func TestMigrationInterrupted(t *testing.T) {
	yes := func(p *testutil.ControlPlane, lose, mute bool) {
		p.Set(func(s *testutil.Settings) { *s.LoseAnswer, *s.MuteOffers = lose, mute })
	}
	t.Run("after the key was stored", func(t *testing.T) {
		plane := testutil.NewControlPlane(testSecret)
		defer plane.Close()
		m := newMachine(t, plane, "")
		id, _ := identity.New("box", plane.URL)
		if err := id.Save(m.path("identity.json"), ""); err != nil {
			t.Fatal(err)
		}
		m.start()
		m.migrated(plane)
		if !m.identity().Key.Equal(id.Key) {
			t.Error("another key was made")
		}
	})
	t.Run("after the offer was stored", func(t *testing.T) {
		plane := testutil.NewControlPlane(testSecret)
		defer plane.Close()
		yes(plane, false, true)
		m := newMachine(t, plane, "")
		m.start()
		eventually(t, "the offer is answered", func() bool { return len(plane.Messages("identity_register")) > 0 })
		if m.identity().Stage != identity.StageOffered {
			t.Error("the offer wasn't stored before it was answered")
		}
		m.stop()
		yes(plane, false, false)
		m.start()
		m.migrated(plane)
	})
	t.Run("the server's answer is lost", func(t *testing.T) {
		plane := testutil.NewControlPlane(testSecret)
		defer plane.Close()
		yes(plane, true, false)
		m := newMachine(t, plane, "")
		m.start()
		m.migrated(plane)
		if number := m.identity().CheckNumber(); number != "" {
			t.Errorf("the check number can't be known, but it is %q", number)
		}
	})
	t.Run("the server's answer is lost and the agent stopped", func(t *testing.T) {
		plane := testutil.NewControlPlane(testSecret)
		defer plane.Close()
		m := newMachine(t, plane, "")
		id, _ := identity.New("box", plane.URL)
		id.Stage, id.ServerKey, id.OfferNonce = identity.StageOffered, plane.Key.Public().(ed25519.PublicKey), "n"
		if err := id.Save(m.path("identity.json"), ""); err != nil {
			t.Fatal(err)
		}
		plane.Put("box", &testutil.Machine{Key: id.Public(), State: deviceauth.StatePending})
		m.start()
		m.migrated(plane)
	})
	t.Run("before the secret was taken out", func(t *testing.T) {
		plane := testutil.NewControlPlane(testSecret)
		defer plane.Close()
		m := newMachine(t, plane, "")
		id, _ := identity.New("box", plane.URL)
		id, err := id.Accept(deviceauth.Registered{ServerKey: deviceauth.EncodeKey(plane.Key.Public().(ed25519.PublicKey)), Nonce: "n"})
		if err != nil {
			t.Fatal(err)
		}
		if err := id.Save(m.path("identity.json"), ""); err != nil {
			t.Fatal(err)
		}
		plane.Put("box", &testutil.Machine{Key: id.Public(), State: deviceauth.StatePending})
		m.start()
		m.migrated(plane)
		if n := count(plane.Connections(), "secret refused") + count(plane.Connections(), "secret"); n != 0 {
			t.Errorf("the secret was used %d times", n)
		}
	})
}

// Without a place for its key the machine goes on as before.
func TestMigrationWithoutStorage(t *testing.T) {
	plane := testutil.NewControlPlane(testSecret)
	defer plane.Close()
	m := newMachine(t, plane, `"identityFile": "no/such/folder/identity.json",`)
	m.start()
	eventually(t, "stats with the shared secret", func() bool { return len(plane.Messages("stats")) > 0 })
	if len(plane.Messages("identity_register")) > 0 || plane.Machine("box") != nil {
		t.Error("a key was registered that isn't stored")
	}
	if !strings.Contains(m.read("agent.log"), "can't get a key of its own") {
		t.Error("nothing is logged")
	}
}

// Somebody pairs the machine while the agent runs: the agent must not write over that.
func TestMigrationLeavesAnotherIdentityAlone(t *testing.T) {
	plane := testutil.NewControlPlane(testSecret)
	defer plane.Close()
	m := newMachine(t, plane, "")
	cfg := m.load()
	log, _ := logging.New(logging.Options{Level: "error"})
	keeper := newIdentityKeeper(cfg, log)
	other, _ := identity.New("box", plane.URL)
	if err := other.Save(cfg.IdentityFile, ""); err != nil {
		t.Fatal(err)
	}
	keeper.emit = func(string, any) error { t.Error("the key was sent"); return nil }
	keeper.offered(offerOf(plane))
	if !m.identity().Key.Equal(other.Key) {
		t.Error("the other identity is gone")
	}
}

func TestSecretThatCantBeRemoved(t *testing.T) {
	registered := func(t *testing.T) (*testutil.ControlPlane, *machine) {
		plane := testutil.NewControlPlane(testSecret)
		t.Cleanup(plane.Close)
		m := newMachine(t, plane, "")
		id, _ := identity.New("box", plane.URL)
		id, _ = id.Accept(deviceauth.Registered{ServerKey: deviceauth.EncodeKey(plane.Key.Public().(ed25519.PublicKey)), Nonce: "n"})
		if err := id.Save(m.path("identity.json"), ""); err != nil {
			t.Fatal(err)
		}
		plane.Put("box", &testutil.Machine{Key: id.Public(), State: deviceauth.StateApproved, Scope: deviceauth.ScopeFull})
		return plane, m
	}
	check := func(t *testing.T, plane *testutil.ControlPlane, m *machine) {
		t.Helper()
		for start := 1; start <= 2; start++ {
			seen := len(plane.Messages("stats"))
			m.start()
			eventually(t, "stats", func() bool { return len(plane.Messages("stats")) > seen })
			raw := plane.Messages("stats")
			if !strings.Contains(string(raw[len(raw)-1]), `"sharedSecretPresent":true`) {
				t.Error("the stats don't say that the secret is still there")
			}
			m.stop()
			if n := strings.Count(m.read("agent.log"), "though this machine has its own key"); n != start {
				t.Errorf("after %d starts it is logged %d times", start, n)
			}
		}
		if n := count(plane.Connections(), "secret refused") + count(plane.Connections(), "secret"); n != 0 {
			t.Errorf("the secret was used %d times", n)
		}
	}
	t.Run("read-only file", func(t *testing.T) {
		if runtime.GOOS != "windows" && os.Geteuid() == 0 {
			t.Skip("root can write to it")
		}
		plane, m := registered(t)
		if err := os.Chmod(m.path("agent-config.json"), 0o400); err != nil {
			t.Fatal(err)
		}
		check(t, plane, m)
		if !strings.Contains(m.read("agent-config.json"), testSecret) {
			t.Error("a read-only file was changed")
		}
	})
	t.Run("environment", func(t *testing.T) {
		plane, m := registered(t)
		t.Setenv("AUTH_TOKEN", testSecret)
		check(t, plane, m)
		if strings.Contains(m.read("agent-config.json"), testSecret) {
			t.Error("the secret is still in the file")
		}
	})
}

func TestStates(t *testing.T) {
	plane := testutil.NewControlPlane(testSecret)
	defer plane.Close()
	m := newMachine(t, plane, "")
	m.start()
	eventually(t, "pending", func() bool { return m.state() == deviceauth.StatePending })
	eventually(t, "the key is used", func() bool { return slices.Contains(plane.Connections(), "key") })
	command := func(state, scope string) {
		t.Helper()
		eventually(t, "the command is sent", func() bool {
			return plane.Command("device_state", map[string]string{"state": state, "scope": scope}) == nil
		})
	}
	command(deviceauth.StateApproved, deviceauth.ScopeReporting)
	eventually(t, "approved", func() bool { return m.state() == deviceauth.StateApproved })
	if s, _ := identity.LoadState(m.path("state.json")); s.Scope != deviceauth.ScopeReporting || s.Name != "box" || s.At == 0 {
		t.Errorf("state.json: %+v", s)
	}
	// The server drops this until the machine is approved for everything, so it has to come again.
	eventually(t, "said at the start", func() bool { return len(plane.Messages("variant_status")) > 0 })
	before := len(plane.Messages("variant_status"))
	command(deviceauth.StateApproved, deviceauth.ScopeFull)
	eventually(t, "said again", func() bool { return len(plane.Messages("variant_status")) == before+1 })
	known := plane.Machine("box")
	known.State = deviceauth.StateRevoked
	plane.Put("box", known)
	tries := len(plane.Connections())
	plane.Drop(4403, "revoked")
	eventually(t, "revoked", func() bool { return m.state() == deviceauth.StateRevoked })
	time.Sleep(2500 * time.Millisecond) // it would be back after one second
	if now := len(plane.Connections()); now != tries {
		t.Errorf("a revoked machine tried again %d times", now-tries)
	}
}

// The server lost or removed the machine.
func TestStateUnknown(t *testing.T) {
	plane := testutil.NewControlPlane("")
	defer plane.Close()
	m := newMachine(t, plane, "")
	id, _ := identity.New("box", plane.URL)
	id, _ = id.Accept(deviceauth.Registered{ServerKey: deviceauth.EncodeKey(plane.Key.Public().(ed25519.PublicKey)), Nonce: "n"})
	if err := id.Save(m.path("identity.json"), ""); err != nil {
		t.Fatal(err)
	}
	m.start()
	eventually(t, "unknown", func() bool { return m.state() == identity.StateUnknown })
	if n := count(plane.Connections(), "key refused"); n < refusalsUntilUnknown {
		t.Errorf("unknown after %d refusals", n)
	}
}

func TestReportingMode(t *testing.T) {
	plane := testutil.NewControlPlane(testSecret)
	defer plane.Close()
	m := newMachine(t, plane, `"mode": "reporting", "admin": {"enableShell": true}, "kiosk": {"enabled": true}, "telephony": {"enabled": true},
  "directMode": {"enabled": true, "listenAddr": "127.0.0.1:0"},`)
	agent := m.start()
	if agent.direct != nil || agent.kiosk != nil || agent.telephony != nil || agent.terminals.Available() == nil {
		t.Error("something was started that isn't for reporting")
	}
	for name, info := range agent.caps.Snapshot() {
		if !reportedCaps[name] && !strings.Contains(info.Detail, "only reports") {
			t.Errorf("capability %s: %+v", name, info)
		}
	}
	eventually(t, "stats", func() bool { return len(plane.Messages("stats")) > 0 })
	// It can't answer the offer, by the protocol, and says what to do.
	eventually(t, "a refusal", func() bool { return len(plane.Messages("command_rejected")) > 0 })
	var refused struct{ Event, Error string }
	if err := json.Unmarshal(plane.Messages("command_rejected")[0], &refused); err != nil || refused.Event != "identity_offer" || refused.Error != "reporting_only" {
		t.Errorf("refused: %+v, %v", refused, err)
	}
	if !strings.Contains(m.read("agent.log"), "compute-agent pair") {
		t.Error("it doesn't say how to get off the shared secret")
	}
}

func offerOf(plane *testutil.ControlPlane) transport.IdentityOffer {
	return transport.IdentityOffer{ServerKey: deviceauth.EncodeKey(plane.Key.Public().(ed25519.PublicKey)), Nonce: "nonce"}
}
