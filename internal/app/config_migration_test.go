package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/sysalerts"
	"github.com/austinkregel/compute-agent/pkg/telemetry"
)

// Values in the config file under test that must never reach a log line or an
// alert, only the names of their keys.
var migrationSecrets = []string{"file-secret-token-0001", "smb-secret-password-0002", "/secret/docker.sock", "env-secret-token-0003"}

const outdatedConfig = `{
	"clientId": "c",
	"serverUrl": "https://example.com",
	"authToken": "file-secret-token-0001",
	"docker": {"enabled": true, "socketPath": "/secret/docker.sock"},
	"dirBrowse": {"smbProfiles": {"nas": {"username": "u", "password": "smb-secret-password-0002"}}}
}`

func writeOutdatedConfig(t *testing.T, mode os.FileMode) string {
	t.Helper()
	t.Setenv("AUTH_TOKEN", "env-secret-token-0003")
	t.Setenv("LOG_FILE", "")
	path := filepath.Join(t.TempDir(), "agent-config.json")
	if err := os.WriteFile(path, []byte(outdatedConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func fileLogger(t *testing.T) (*logging.Logger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.log")
	log, err := logging.New(logging.Options{File: path, Level: "info"})
	if err != nil {
		t.Fatal(err)
	}
	return log, path
}

func assertNoSecrets(t *testing.T, where, text string) {
	t.Helper()
	for _, s := range migrationSecrets {
		if strings.Contains(text, s) {
			t.Errorf("%s holds the value %q:\n%s", where, s, text)
		}
	}
}

func TestLogConfigMigration_NamesKeysNotValues(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		level   string
		message string
	}{
		{"rewritten", 0o600, "INFO", "config file migrated"},
		{"not rewritten", 0o400, "ERROR", "config file could not be migrated; running on the migrated config in memory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeOutdatedConfig(t, tc.mode)
			_, m, err := config.LoadAndMigrate(path)
			if err != nil {
				t.Fatal(err)
			}
			log, logPath := fileLogger(t)
			LogConfigMigration(log, m)
			log.Sync()

			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			var entry struct {
				Level   string   `json:"level"`
				Msg     string   `json:"msg"`
				Path    string   `json:"path"`
				Removed []string `json:"removed"`
				Added   []string `json:"added"`
				Error   string   `json:"error"`
			}
			if err := json.Unmarshal(raw, &entry); err != nil {
				t.Fatalf("log is not one JSON entry: %v\n%s", err, raw)
			}
			if entry.Level != tc.level || entry.Msg != tc.message || entry.Path != path {
				t.Errorf("entry = %+v", entry)
			}
			if strings.Join(entry.Removed, ",") != "docker,docker.enabled,docker.socketPath" {
				t.Errorf("removed = %v, want docker, docker.enabled, docker.socketPath", entry.Removed)
			}
			if !contains(entry.Added, "dirBrowse.smbProfiles.nas.domain") || !contains(entry.Added, "shell.idleTimeoutSec") {
				t.Errorf("added = %v", entry.Added)
			}
			if tc.mode == 0o400 && entry.Error != "the file is read-only" {
				t.Errorf("error = %q", entry.Error)
			}
			assertNoSecrets(t, "the log", string(raw))
		})
	}
}

// admin.commandToken was a secret. A file still holding it after the setting
// was removed loads; migration drops both keys, and what the agent logs, and
// the alert it raises when the file cannot be rewritten, name the keys only.
func TestConfigMigration_DropsCommandTokenWithoutRevealingIt(t *testing.T) {
	const secret = "robin-test-token"
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"rewritten", 0o600},
		{"not rewritten", 0o400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AUTH_TOKEN", "")
			t.Setenv("LOG_FILE", "")
			path := filepath.Join(t.TempDir(), "agent-config.json")
			content := `{"clientId": "Robin", "serverUrl": "https://example.com", "authToken": "robin-auth-token",
				"admin": {"requireToken": true, "commandToken": "` + secret + `"}}`
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}

			_, m, err := config.LoadAndMigrate(path)
			if err != nil {
				t.Fatalf("a file holding the removed keys must load: %v", err)
			}
			if !contains(m.Removed, "admin.commandToken") || !contains(m.Removed, "admin.requireToken") {
				t.Errorf("removed = %v, want admin.commandToken and admin.requireToken", m.Removed)
			}

			log, logPath := fileLogger(t)
			LogConfigMigration(log, m)
			log.Sync()
			logged, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(logged), "admin.commandToken") {
				t.Errorf("the log does not name the removed key:\n%s", logged)
			}
			if strings.Contains(string(logged), secret) {
				t.Errorf("the log holds the command token:\n%s", logged)
			}

			file, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode == 0o600 {
				if !m.Rewritten || strings.Contains(string(file), "requireToken") || strings.Contains(string(file), "commandToken") {
					t.Errorf("Rewritten = %v; the file still holds the removed keys:\n%s", m.Rewritten, file)
				}
				return
			}
			if m.Err == nil || string(file) != content {
				t.Fatalf("Err = %v; a read-only file must be left as it was", m.Err)
			}
			alert := configMigrationAlertMessage(m, sysalerts.DefaultConfig().MaxMessageLen)
			if !strings.Contains(alert, "admin.commandToken") || strings.Contains(alert, secret) {
				t.Errorf("alert = %q, want the key named and the token absent", alert)
			}
		})
	}
}

func TestLogConfigMigration_SilentWhenNothingToDo(t *testing.T) {
	log, logPath := fileLogger(t)
	LogConfigMigration(log, config.Migration{Path: "/x"})
	log.Sync()
	if raw, _ := os.ReadFile(logPath); len(raw) != 0 {
		t.Errorf("logged %s", raw)
	}
}

// An agent whose config file could not be migrated still starts, on the
// migrated config, and, where the alert settings allow it, reports the failure
// as a machine alert in every stats sample.
func TestRaiseConfigMigrationAlert_InEveryStatsSample(t *testing.T) {
	path := writeOutdatedConfig(t, 0o400)
	cfg, m, err := config.LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Err == nil {
		t.Fatal("expected the rewrite to fail")
	}
	// The default is on for Linux only; this test is about where it is on.
	cfg.Alerts.Enabled = true
	log, _ := logging.New(logging.Options{Level: "error"})
	agent, err := New(cfg, "", log)
	if err != nil {
		t.Fatal(err)
	}
	// Record what the agent's stats would carry.
	rec := &recordingEmitter{}
	if agent.telemetry, err = telemetry.NewPublisher(cfg, log, rec); err != nil {
		t.Fatal(err)
	}

	agent.RaiseConfigMigrationAlert(m)

	var first sysalerts.Alert
	for i := 0; i < 3; i++ {
		agent.telemetry.EmitNow()
		alert, raw := configAlert(t, rec.last())
		if i == 0 {
			first = alert
			t.Logf("alert as sent: %s", raw)
		} else if alert != first {
			t.Errorf("sample %d alert = %+v, want %+v", i, alert, first)
		}
	}

	if first.Severity != "error" || first.Category != "config" || first.Source != "agent" || first.Count != 1 {
		t.Errorf("alert = %+v", first)
	}
	wantStart := fmt.Sprintf("Config at %s could not be migrated: the file is read-only. Removed: docker, docker.enabled, docker.socketPath. Missing: ", path)
	if !strings.HasPrefix(first.Message, wantStart) {
		t.Errorf("message = %q\nwant it to start %q", first.Message, wantStart)
	}
	if len(first.Message) > 500 {
		t.Errorf("message is %d bytes, over the 500 cap", len(first.Message))
	}
	assertNoSecrets(t, "the alert", first.Message)

	// The agent runs on the migrated config: the file's values, the defaults
	// it lacked, and the environment's override.
	if cfg.AuthToken != "env-secret-token-0003" || cfg.Shell.IdleTimeoutSec != 60 {
		t.Errorf("config not migrated in memory: token=%q idle=%d", cfg.AuthToken, cfg.Shell.IdleTimeoutSec)
	}
}

// With alerts turned off the config alert is not reported either.
func TestRaiseConfigMigrationAlert_RespectsAlertsDisabled(t *testing.T) {
	path := writeOutdatedConfig(t, 0o400)
	cfg, m, err := config.LoadAndMigrate(path)
	if err != nil || m.Err == nil {
		t.Fatalf("err=%v migration=%+v", err, m)
	}
	cfg.Alerts.Enabled = false
	log, _ := logging.New(logging.Options{Level: "error"})
	agent, err := New(cfg, "", log)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingEmitter{}
	if agent.telemetry, err = telemetry.NewPublisher(cfg, log, rec); err != nil {
		t.Fatal(err)
	}
	agent.RaiseConfigMigrationAlert(m)
	agent.telemetry.EmitNow()
	raw, _ := json.Marshal(rec.last())
	if strings.Contains(string(raw), `"category":"config"`) {
		t.Errorf("config alert reported with alerts disabled: %s", raw)
	}
}

func TestRaiseConfigMigrationAlert_NothingWhenRewritten(t *testing.T) {
	path := writeOutdatedConfig(t, 0o600)
	cfg, m, err := config.LoadAndMigrate(path)
	if err != nil || !m.Rewritten {
		t.Fatalf("err=%v migration=%+v", err, m)
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	agent, err := New(cfg, "", log)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingEmitter{}
	if agent.telemetry, err = telemetry.NewPublisher(cfg, log, rec); err != nil {
		t.Fatal(err)
	}
	agent.RaiseConfigMigrationAlert(m)
	agent.telemetry.EmitNow()
	var stats struct {
		Data struct {
			Alerts *sysalerts.AlertSnapshot `json:"alerts"`
		} `json:"data"`
	}
	raw, _ := json.Marshal(rec.last())
	if err := json.Unmarshal(raw, &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Data.Alerts != nil {
		for _, a := range stats.Data.Alerts.Alerts {
			if a.Category == "config" {
				t.Errorf("unexpected config alert %+v", a)
			}
		}
	}
}

func TestConfigMigrationAlertMessage_FitsTheCap(t *testing.T) {
	long := func(prefix string, n int) []string {
		var names []string
		for i := 0; i < n; i++ {
			names = append(names, fmt.Sprintf("%s.someRatherLongKeyName%02d", prefix, i))
		}
		return names
	}
	m := config.Migration{
		Path:    "/etc/compute-agent/agent-config.json",
		Removed: long("removed", 20),
		Added:   long("added", 40),
		Err:     fmt.Errorf("the file is read-only"),
	}
	msg := configMigrationAlertMessage(m, 500)
	if len(msg) > 500 {
		t.Fatalf("message is %d bytes:\n%s", len(msg), msg)
	}
	if !strings.HasPrefix(msg, "Config at /etc/compute-agent/agent-config.json could not be migrated: the file is read-only. Removed: removed.someRatherLongKeyName00") {
		t.Errorf("message = %q", msg)
	}
	if !strings.Contains(msg, " more. Missing: added.someRatherLongKeyName00") || !strings.HasSuffix(msg, " more.") {
		t.Errorf("message does not say how many names it left out: %q", msg)
	}

	short := config.Migration{Path: "/c.json", Removed: []string{"docker"}, Added: []string{"a", "b"}, Err: fmt.Errorf("boom")}
	if got, want := configMigrationAlertMessage(short, 500), "Config at /c.json could not be migrated: boom. Removed: docker. Missing: a, b."; got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}

type recordingEmitter struct {
	payloads []any
}

func (r *recordingEmitter) Emit(event string, payload any) error {
	if event == "stats" {
		r.payloads = append(r.payloads, payload)
	}
	return nil
}

func (r *recordingEmitter) last() any {
	if len(r.payloads) == 0 {
		return nil
	}
	return r.payloads[len(r.payloads)-1]
}

// configAlert returns the one config alert in a stats payload, and its JSON.
func configAlert(t *testing.T, payload any) (sysalerts.Alert, []byte) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var stats struct {
		Data struct {
			Alerts *struct {
				Alerts []json.RawMessage `json:"alerts"`
			} `json:"alerts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Data.Alerts == nil {
		t.Fatalf("stats sample has no alerts: %s", raw)
	}
	var found []sysalerts.Alert
	var foundRaw []byte
	for _, r := range stats.Data.Alerts.Alerts {
		var a sysalerts.Alert
		if err := json.Unmarshal(r, &a); err != nil {
			t.Fatal(err)
		}
		if a.Category == "config" {
			found = append(found, a)
			foundRaw = r
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one config alert, got %d in %s", len(found), raw)
	}
	return found[0], foundRaw
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
