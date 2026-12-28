package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// clearConfigEnv unsets every variable Load reads, for the test's duration, so
// the host's environment cannot leak into what a test expects in the file.
func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"CLIENT_ID", "SERVER_URL", "AUTH_TOKEN", "STATS_INTERVAL_SEC", "HEARTBEAT_INTERVAL_SEC",
		"UPDATE_CHECK_INTERVAL_HOURS", "UPDATE_CHECK_ENABLED", "PONG_TIMEOUT_SEC", "OHM_PORT",
		"ADMIN_ALLOWED_COMMANDS", "AGENT_SKIP_TLS_VERIFY", "AGENT_LOGIN_ENABLED",
		"AGENT_LOGIN_PASSWORDLESS", "LOG_FILE",
	} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
}

func writeConfigFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent-config.json")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile's mode is subject to the umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	raw := mustRead(t, path)
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s is not a JSON object: %v\n%s", path, err, raw)
	}
	return v
}

// lookup follows a dot-path through decoded JSON objects.
func lookup(v map[string]any, path string) (any, bool) {
	var cur any = v
	for _, key := range strings.Split(path, ".") {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = obj[key]; !ok {
			return nil, false
		}
	}
	return cur, true
}

const minimalConfig = `{"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token"}`

// migratedMinimal is what minimalConfig becomes, as bytes.
func migratedMinimal(t *testing.T) []byte {
	t.Helper()
	cfg := defaultConfig()
	cfg.ClientID, cfg.ServerURL, cfg.AuthToken = "c", "https://example.com", "file-token"
	data, err := encodeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLoadAndMigrate_DropsRemovedKeys(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, `{
		"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token",
		"docker": {"enabled": true, "socketPath": "/var/run/docker.sock"},
		"variant": {"desired": "headless", "current": "kiosk"}
	}`, 0o600)

	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Err != nil || !m.Rewritten {
		t.Fatalf("expected a rewrite, got Rewritten=%v Err=%v", m.Rewritten, m.Err)
	}
	wantRemoved := []string{"docker", "docker.enabled", "docker.socketPath", "variant.current"}
	if !reflect.DeepEqual(m.Removed, wantRemoved) {
		t.Errorf("Removed = %v, want %v", m.Removed, wantRemoved)
	}
	file := readJSON(t, path)
	if _, ok := file["docker"]; ok {
		t.Error("docker is still in the file")
	}
	if _, ok := lookup(file, "variant.current"); ok {
		t.Error("variant.current is still in the file")
	}
	if cfg.ClientID != "c" || cfg.AuthToken != "file-token" {
		t.Errorf("loaded config lost the file's values: %+v", cfg)
	}
}

// admin.requireToken and admin.commandToken are gone: the control plane never
// sent a token on admin_run, and every command already carries the session
// signature. A file holding them, in any combination, including the one the
// loader used to refuse (required with no token), loads and is migrated
// without them. The token's value is a secret: it is in neither the file nor
// anything the migration reports.
func TestLoadAndMigrate_DropsCommandTokenSettings(t *testing.T) {
	const secret = "robin-test-token"
	for name, tc := range map[string]struct {
		admin       string
		wantRemoved []string
	}{
		"required, token set":   {`{"requireToken": true, "commandToken": "` + secret + `"}`, []string{"admin.commandToken", "admin.requireToken"}},
		"required, token empty": {`{"requireToken": true, "commandToken": ""}`, []string{"admin.commandToken", "admin.requireToken"}},
		"required, no token":    {`{"requireToken": true}`, []string{"admin.requireToken"}},
		"not required":          {`{"requireToken": false, "commandToken": ""}`, []string{"admin.commandToken", "admin.requireToken"}},
		"token alone":           {`{"commandToken": "` + secret + `"}`, []string{"admin.commandToken"}},
	} {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			path := writeConfigFile(t, `{"clientId": "Robin", "serverUrl": "https://example.com", "authToken": "file-token", "admin": `+tc.admin+`}`, 0o600)

			cfg, m, err := LoadAndMigrate(path)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if m.Err != nil || !m.Rewritten {
				t.Fatalf("expected a rewrite, got Rewritten=%v Err=%v", m.Rewritten, m.Err)
			}
			if !reflect.DeepEqual(m.Removed, tc.wantRemoved) {
				t.Errorf("Removed = %v, want %v", m.Removed, tc.wantRemoved)
			}
			file := readJSON(t, path)
			for _, key := range []string{"admin.requireToken", "admin.commandToken"} {
				if _, ok := lookup(file, key); ok {
					t.Errorf("%s is still in the file", key)
				}
			}
			if raw := mustRead(t, path); bytes.Contains(raw, []byte(secret)) {
				t.Errorf("the migrated file still holds the token:\n%s", raw)
			}
			if report := fmt.Sprintf("%+v", m); strings.Contains(report, secret) {
				t.Errorf("the migration report holds the token: %s", report)
			}
			if cfg.ClientID != "Robin" {
				t.Errorf("loaded config lost the file's values: %+v", cfg)
			}

			// The file now holds only what this release reads.
			again, m2, err := LoadAndMigrate(path)
			if err != nil || m2.Needed() || again.ClientID != "Robin" {
				t.Errorf("second load: err=%v needed=%v", err, m2.Needed())
			}
		})
	}
}

func TestLoadAndMigrate_AddsMissingDefaults(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, `{
		"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token",
		"statsIntervalSec": 30,
		"shell": {"command": "/bin/zsh"}
	}`, 0o600)

	_, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Err != nil || !m.Rewritten {
		t.Fatalf("expected a rewrite, got Rewritten=%v Err=%v", m.Rewritten, m.Err)
	}
	if len(m.Removed) != 0 || len(m.Changed) != 0 {
		t.Errorf("Removed = %v, Changed = %v, want neither", m.Removed, m.Changed)
	}
	for _, key := range []string{"heartbeatIntervalSec", "shell.idleTimeoutSec", "shell.login", "transport", "transport.maxClockSkewSec", "telephony.companionAddr"} {
		if !slices.Contains(m.Added, key) {
			t.Errorf("Added lacks %s: %v", key, m.Added)
		}
	}
	for _, key := range []string{"statsIntervalSec", "shell", "shell.command", "clientId"} {
		if slices.Contains(m.Added, key) {
			t.Errorf("Added has %s, which the file already had", key)
		}
	}

	file := readJSON(t, path)
	for path, want := range map[string]any{
		"statsIntervalSec":          float64(30), // the file's own values
		"shell.command":             "/bin/zsh",
		"heartbeatIntervalSec":      float64(20), // defaults
		"shell.idleTimeoutSec":      float64(60),
		"transport.maxClockSkewSec": float64(300),
		"telephony.companionAddr":   "127.0.0.1:47800",
	} {
		if got, ok := lookup(file, path); !ok || got != want {
			t.Errorf("file %s = %v (present %v), want %v", path, got, ok, want)
		}
	}

	raw := mustRead(t, path)
	if !bytes.HasSuffix(raw, []byte("}\n")) || !bytes.Contains(raw, []byte("\n  \"clientId\": \"c\",\n")) {
		t.Errorf("file is not two-space indented with a trailing newline:\n%s", raw)
	}
}

func TestLoadAndMigrate_NoRewriteWhenOnlyFormattingDiffers(t *testing.T) {
	clearConfigEnv(t)
	// The migrated content, compacted and with its keys in another order: the
	// same config, formatted differently.
	var v map[string]any
	if err := json.Unmarshal(migratedMinimal(t), &v); err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(v) // sorted keys, no indent
	if err != nil {
		t.Fatal(err)
	}
	// An omitempty field spelled out with its empty value reads back the same.
	compact = bytes.Replace(compact, []byte(`"variant":{`), []byte(`"variant":{"lastSwitchError":"",`), 1)
	path := writeConfigFile(t, string(compact), 0o600)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	_, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Needed() || m.Rewritten || m.Err != nil {
		t.Fatalf("expected nothing to do, got %+v", m)
	}
	if !bytes.Equal(mustRead(t, path), compact) {
		t.Error("the file was changed")
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) || !os.SameFile(before, after) {
		t.Error("the file was replaced")
	}
}

func TestLoadAndMigrate_SecondRunFindsNothing(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, minimalConfig, 0o600)
	if _, m, err := LoadAndMigrate(path); err != nil || !m.Rewritten {
		t.Fatalf("first run: Rewritten=%v err=%v Err=%v", m.Rewritten, err, m.Err)
	}
	if got, want := mustRead(t, path), migratedMinimal(t); !bytes.Equal(got, want) {
		t.Errorf("migrated file:\n%s\nwant:\n%s", got, want)
	}
	_, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Needed() || m.Rewritten {
		t.Fatalf("second run found more to do: %+v", m)
	}
}

func TestLoadAndMigrate_EnvOverridesNotPersisted(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("AUTH_TOKEN", "env-secret-token-1234")
	t.Setenv("SERVER_URL", "https://env.example.com")
	t.Setenv("STATS_INTERVAL_SEC", "7")
	t.Setenv("ADMIN_ALLOWED_COMMANDS", "env-only-command")
	path := writeConfigFile(t, minimalConfig, 0o600)

	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Rewritten {
		t.Fatalf("expected a rewrite, got %+v", m)
	}
	if cfg.AuthToken != "env-secret-token-1234" || cfg.ServerURL != "https://env.example.com" || cfg.StatsIntervalSec != 7 {
		t.Errorf("overrides not applied in memory: %+v", cfg)
	}
	raw := mustRead(t, path)
	for _, s := range []string{"env-secret-token-1234", "env.example.com", "env-only-command"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("the file holds the override %q:\n%s", s, raw)
		}
	}
	if !bytes.Equal(raw, migratedMinimal(t)) {
		t.Errorf("file:\n%s\nwant the file's values over the defaults:\n%s", raw, migratedMinimal(t))
	}
}

// A token only the environment supplies never reaches the file, and neither
// does the key for one.
func TestLoadAndMigrate_EnvOnlyTokenNotPersisted(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("AUTH_TOKEN", "env-secret-token-5678")
	path := writeConfigFile(t, `{"clientId": "c", "serverUrl": "https://example.com"}`, 0o600)

	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthToken != "env-secret-token-5678" {
		t.Errorf("AuthToken = %q", cfg.AuthToken)
	}
	// Machines no longer share a secret, so its absence is nothing to fill in.
	if slices.Contains(m.Added, "authToken") {
		t.Errorf("Added = %v, with authToken among them", m.Added)
	}
	if bytes.Contains(mustRead(t, path), []byte("env-secret-token-5678")) {
		t.Error("the environment's token was written to the file")
	}
	if got, there := readJSON(t, path)["authToken"]; there {
		t.Errorf("file authToken = %v, want no such key", got)
	}
}

func TestLoadAndMigrate_PostMergeValuesNotPersisted(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("LOG_FILE", "/env/derived.log")
	path := writeConfigFile(t, `{
		"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token",
		"admin": {"rateLimitMax": 5},
		"dirBrowse": {"smbProfiles": null}
	}`, 0o600)

	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Rewritten {
		t.Fatalf("expected a rewrite, got %+v", m)
	}
	// applyPostMerge derived these in memory...
	if cfg.Logging.FilePath != "/env/derived.log" || cfg.DirBrowse.SMBProfiles == nil {
		t.Fatalf("post-merge values not applied in memory: log=%q smb=%v",
			cfg.Logging.FilePath, cfg.DirBrowse.SMBProfiles)
	}
	// ...but the file holds what it said, over the defaults. The rate-limit
	// window is a plain default, so the file gets it like any missing key.
	file := readJSON(t, path)
	if cfg.Admin.RateLimitWindowSec != 60 {
		t.Errorf("admin.rateLimitWindowSec = %d, want the default 60", cfg.Admin.RateLimitWindowSec)
	}
	if got, _ := lookup(file, "admin.rateLimitWindowSec"); got != float64(60) {
		t.Errorf("file admin.rateLimitWindowSec = %v, want 60", got)
	}
	if got, _ := lookup(file, "logging.file"); got != "agent.log" {
		t.Errorf("file logging.file = %v, want agent.log", got)
	}
	if got, ok := lookup(file, "dirBrowse.smbProfiles"); !ok || got != nil {
		t.Errorf("file dirBrowse.smbProfiles = %v (present %v), want null", got, ok)
	}
	if bytes.Contains(mustRead(t, path), []byte("/env/derived.log")) {
		t.Error("LOG_FILE was written to the file")
	}
}

func TestLoadAndMigrate_KeepsFileMode(t *testing.T) {
	clearConfigEnv(t)
	for _, mode := range []os.FileMode{0o600, 0o640} {
		path := writeConfigFile(t, minimalConfig, mode)
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, m, err := LoadAndMigrate(path); err != nil || !m.Rewritten {
			t.Fatalf("mode %o: Rewritten=%v err=%v Err=%v", mode, m.Rewritten, err, m.Err)
		}
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if after.Mode() != before.Mode() {
			t.Errorf("mode after migration = %v, want %v", after.Mode(), before.Mode())
		}
		// The temporary file is gone.
		if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
			t.Errorf("directory holds %d entries after migration, want 1", len(entries))
		}
	}
}

func TestLoadAndMigrate_FollowsSymlink(t *testing.T) {
	clearConfigEnv(t)
	target := writeConfigFile(t, minimalConfig, 0o600)
	link := filepath.Join(t.TempDir(), "agent-config.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, m, err := LoadAndMigrate(link); err != nil || !m.Rewritten {
		t.Fatalf("Rewritten=%v err=%v Err=%v", m.Rewritten, err, m.Err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v %v", info, err)
	}
	if !bytes.Equal(mustRead(t, target), migratedMinimal(t)) {
		t.Error("the link's target was not migrated")
	}
}

// When the file cannot be rewritten the config still loads, migrated in
// memory, and Migration.Err says why. Both cases hold whatever the agent's
// privileges: the read-only check is on the mode bits, and fileops refuses a
// hard-linked file because its other name would keep the old content.
func TestLoadAndMigrate_UnwritableFile(t *testing.T) {
	const content = `{"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token", "docker": {"enabled": true}}`
	cases := map[string]func(t *testing.T) string{
		"read-only file": func(t *testing.T) string {
			return writeConfigFile(t, content, 0o400)
		},
		"hard-linked file": func(t *testing.T) string {
			path := writeConfigFile(t, content, 0o600)
			if err := os.Link(path, path+".other"); err != nil {
				t.Fatal(err)
			}
			return path
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			path := setup(t)
			before := mustRead(t, path)

			cfg, m, err := LoadAndMigrate(path)
			if err != nil {
				t.Fatalf("load failed: %v", err)
			}
			if m.Err == nil || m.Rewritten {
				t.Fatalf("expected a failed rewrite, got Rewritten=%v Err=%v", m.Rewritten, m.Err)
			}
			if !reflect.DeepEqual(m.Removed, []string{"docker", "docker.enabled"}) || len(m.Added) == 0 {
				t.Errorf("Removed = %v, Added = %v", m.Removed, m.Added)
			}
			if !bytes.Equal(mustRead(t, path), before) {
				t.Error("the file was changed")
			}
			if cfg.ClientID != "c" || cfg.Transport.MaxClockSkewSec != 300 || cfg.Shell.IdleTimeoutSec != 60 {
				t.Errorf("config not migrated in memory: %+v", cfg)
			}
			if strings.Contains(m.Err.Error(), "file-token") {
				t.Errorf("error holds a value: %v", m.Err)
			}
		})
	}
}

// A config that does not validate is reported, and its file left alone.
func TestLoadAndMigrate_InvalidConfigNotRewritten(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, `{"serverUrl": "https://example.com", "authToken": "file-token"}`, 0o600)
	before := mustRead(t, path)
	if _, _, err := LoadAndMigrate(path); err == nil {
		t.Fatal("expected a validation error")
	}
	if !bytes.Equal(mustRead(t, path), before) {
		t.Error("the file was changed")
	}
}

// Load itself never writes.
func TestLoad_DoesNotWrite(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, `{"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token", "docker": {}}`, 0o600)
	before := mustRead(t, path)
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mustRead(t, path), before) {
		t.Error("Load changed the file")
	}
}

// PlanMigration is LoadAndMigrate without the write: --check-config uses it, so
// it must leave the file as it was, accept and refuse what LoadAndMigrate does
// with the same error, and plan the migration LoadAndMigrate then makes.
func TestPlanMigration_WritesNothingAndPlansWhatLoadAndMigrateDoes(t *testing.T) {
	clearConfigEnv(t)
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"removed keys", `{"clientId":"c","serverUrl":"wss://example.com","authToken":"t","admin":{"requireToken":true,"commandToken":""},"docker":{"enabled":true}}`},
		{"current file", ""},
		{"refused value", `{"clientId":"c","serverUrl":"wss://example.com","authToken":"t","pongTimeoutSec":0}`},
		{"refused null", `{"clientId":"c","serverUrl":"wss://example.com","authToken":"t","statsIntervalSec":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := tc.content
			if content == "" {
				// A file LoadAndMigrate has already brought up to date.
				seed := writeConfigFile(t, `{"clientId":"c","serverUrl":"wss://example.com","authToken":"t"}`, 0o600)
				if _, m, err := LoadAndMigrate(seed); err != nil || !m.Rewritten {
					t.Fatalf("seed migration: err %v, %+v", err, m)
				}
				content = string(mustRead(t, seed))
			}
			path := writeConfigFile(t, content, 0o600)

			plan, planErr := PlanMigration(path)
			if got := string(mustRead(t, path)); got != content {
				t.Fatalf("PlanMigration changed the file:\nbefore %s\nafter  %s", content, got)
			}
			if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
				t.Fatalf("PlanMigration left %v next to the file (err %v)", entries, err)
			}

			cfg, m, err := LoadAndMigrate(path)
			if (planErr == nil) != (err == nil) {
				t.Fatalf("PlanMigration error %v, LoadAndMigrate error %v", planErr, err)
			}
			if err != nil {
				if planErr.Error() != err.Error() {
					t.Fatalf("PlanMigration said %q, LoadAndMigrate said %q", planErr, err)
				}
				return
			}
			if plan.Migration.Rewritten || plan.Migration.Err != nil {
				t.Fatalf("plan reports a write: %+v", plan.Migration)
			}
			if !reflect.DeepEqual(plan.Config, cfg) {
				t.Fatalf("plan config %+v, LoadAndMigrate config %+v", plan.Config, cfg)
			}
			if !slices.Equal(plan.Migration.Removed, m.Removed) || !slices.Equal(plan.Migration.Added, m.Added) || !slices.Equal(plan.Migration.Changed, m.Changed) {
				t.Fatalf("plan %+v, LoadAndMigrate made %+v", plan.Migration, m)
			}
			if m.Rewritten != m.Needed() {
				t.Fatalf("LoadAndMigrate rewrote %v for a migration that needed it %v", m.Rewritten, m.Needed())
			}
		})
	}
}
