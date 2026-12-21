package config

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/sysalerts"
)

// required is minimalConfig without its closing brace, for adding keys.
const required = `{"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token"`

func TestDefaultConfig_PassesValidate(t *testing.T) {
	if err := withDefaults(Config{ClientID: "c", ServerURL: "https://example.com", AuthToken: "t"}).Validate(); err != nil {
		t.Fatalf("the defaults do not validate: %v", err)
	}
}

// Defaults is what code that builds a config starts from, so it must be what a
// file holding nothing but the identity loads as.
func TestDefaults_AreWhatAnEmptyFileLoadsAs(t *testing.T) {
	clearConfigEnv(t)
	loaded, err := Load(writeConfigFile(t, minimalConfig, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	want := Defaults()
	want.ClientID, want.ServerURL, want.AuthToken = loaded.ClientID, loaded.ServerURL, loaded.AuthToken
	// Where the file is, no default can say.
	want.Path, want.IdentityFile = loaded.Path, filepath.Join(filepath.Dir(loaded.Path), want.IdentityFile)
	if !reflect.DeepEqual(*loaded, want) {
		t.Fatalf("Defaults() differs from a loaded file of only the identity:\n got %+v\nwant %+v", want, *loaded)
	}
}

func TestLoad_RateLimitWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		admin   string
		want    int
		wantErr bool
	}{
		"absent with a limit takes 60":  {admin: `{"rateLimitMax": 5}`, want: 60},
		"explicit with a limit is kept": {admin: `{"rateLimitMax": 5, "rateLimitWindowSec": 30}`, want: 30},
		"0 with a limit is refused":     {admin: `{"rateLimitMax": 5, "rateLimitWindowSec": 0}`, wantErr: true},
		"negative with a limit refused": {admin: `{"rateLimitMax": 5, "rateLimitWindowSec": -1}`, wantErr: true},
		"0 without a limit is kept":     {admin: `{"rateLimitMax": 0, "rateLimitWindowSec": 0}`, want: 0},
	} {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			path := writeConfigFile(t, required+`, "admin": `+tc.admin+`}`, 0o600)
			cfg, err := Load(path)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "admin.rateLimitWindowSec") {
					t.Fatalf("err = %v, want one naming admin.rateLimitWindowSec", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Admin.RateLimitWindowSec != tc.want {
				t.Errorf("admin.rateLimitWindowSec = %d, want %d", cfg.Admin.RateLimitWindowSec, tc.want)
			}
		})
	}
}

// Each of these values was once replaced by a default where it is read. Now
// the config is refused, naming the key.
func TestLoad_RefusesValuesThatWouldBeReplacedByDefaults(t *testing.T) {
	for key, fragment := range map[string]string{
		"statsIntervalSec":                 `"statsIntervalSec": 0`,
		"heartbeatIntervalSec":             `"heartbeatIntervalSec": 0`,
		"pongTimeoutSec":                   `"pongTimeoutSec": -5`,
		"updateCheckIntervalHours":         `"updateCheckIntervalHours": 0`,
		"openHardwareMonitorPort":          `"openHardwareMonitorPort": 0`,
		"admin.maxConcurrent":              `"admin": {"maxConcurrent": 0}`,
		"admin.defaultTimeoutSec":          `"admin": {"defaultTimeoutSec": 0}`,
		"admin.rateLimitMax":               `"admin": {"rateLimitMax": -1}`,
		"admin.allowlistMode":              `"admin": {"allowlistMode": "authoritative"}`,
		"transport.path":                   `"transport": {"path": ""}`,
		"transport.maxClockSkewSec":        `"transport": {"maxClockSkewSec": 0}`,
		"logging.level":                    `"logging": {"level": "verbose"}`,
		"shell.idleTimeoutSec":             `"shell": {"idleTimeoutSec": -1}`,
		"dirBrowse.sshHostKeyPolicy":       `"dirBrowse": {"sshHostKeyPolicy": ""}`,
		"kiosk.defaultKind":                `"kiosk": {"defaultKind": ""}`,
		"kiosk.defaultLayout":              `"kiosk": {"defaultLayout": ""}`,
		"kiosk.listenAddr":                 `"kiosk": {"listenAddr": ""}`,
		"admin.trustedSigners[0]":          `"admin": {"trustedSigners": ["not-a-key"]}`,
		"admin.trustedSigners[1]":          `"admin": {"trustedSigners": ["` + ReleaseKey + `", " "]}`,
		"admin.allowedCommands[2]":         `"admin": {"allowedCommands": ["git status", "", "echo \"unterminated"]}`,
		"admin.allowedCommands[1]":         `"admin": {"allowedCommands": ["uptime", "\"\""]}`,
		"alerts.scanIntervalSec":           `"alerts": {"scanIntervalSec": 0}`,
		"alerts.maxAlerts":                 `"alerts": {"maxAlerts": 0}`,
		"alerts.lookbackHours":             `"alerts": {"lookbackHours": 0}`,
		"directMode.maxConns":              `"directMode": {"maxConns": 0}`,
		"directMode.maxUploadBytes":        `"directMode": {"maxUploadBytes": 0}`,
		"directMode.oidc.probeIntervalSec": `"directMode": {"oidc": {"probeIntervalSec": 0}}`,
		"directMode.oidc.requiredScope":    `"directMode": {"oidc": {"requiredScope": ""}}`,
	} {
		t.Run(key, func(t *testing.T) {
			clearConfigEnv(t)
			path := writeConfigFile(t, required+`, `+fragment+`}`, 0o600)
			before := mustRead(t, path)
			_, m, err := LoadAndMigrate(path)
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("err = %v, want one naming %s", err, key)
			}
			if m.Rewritten || string(mustRead(t, path)) != string(before) {
				t.Error("a refused config was rewritten")
			}
		})
	}
}

func TestLoad_RefusesAnEnvOverrideOfZero(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("STATS_INTERVAL_SEC", "0")
	path := writeConfigFile(t, minimalConfig, 0o600)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "statsIntervalSec") {
		t.Fatalf("err = %v, want one naming statsIntervalSec", err)
	}
}

// An override that can't be read as its setting's type stops the load, naming
// the variable; it was dropped before, leaving the file's value in force.
func TestLoad_RefusesAnUnreadableEnvOverride(t *testing.T) {
	for name, value := range map[string]string{
		"STATS_INTERVAL_SEC":          "30s",
		"HEARTBEAT_INTERVAL_SEC":      "ten",
		"UPDATE_CHECK_INTERVAL_HOURS": "1.5",
		"PONG_TIMEOUT_SEC":            "x",
		"OHM_PORT":                    "port",
		"UPDATE_CHECK_ENABLED":        "y",
		"AGENT_SKIP_TLS_VERIFY":       "t",
		"AGENT_LOGIN_ENABLED":         "enabled",
	} {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			t.Setenv(name, value)
			path := writeConfigFile(t, minimalConfig, 0o600)
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), value) {
				t.Fatalf("err = %v, want one naming %s=%q", err, name, value)
			}
		})
	}
}

func TestLoad_NamesEveryUnreadableEnvOverride(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("STATS_INTERVAL_SEC", "fast")
	t.Setenv("AGENT_SKIP_TLS_VERIFY", "maybe")
	_, err := Load(writeConfigFile(t, minimalConfig, 0o600))
	if err == nil || !strings.Contains(err.Error(), "STATS_INTERVAL_SEC") || !strings.Contains(err.Error(), "AGENT_SKIP_TLS_VERIFY") {
		t.Fatalf("err = %v, want one naming both variables", err)
	}
}

// The agent reads a boolean variable as docker/entrypoint.sh's to_bool does,
// since in a container both read the same variable.
func TestLoad_ReadsEnvBooleansAsTheEntrypointDoes(t *testing.T) {
	for value, want := range map[string]bool{
		"1": true, "true": true, "YES": true, "On": true,
		"0": false, "False": false, "no": false, "OFF": false,
	} {
		t.Run(value, func(t *testing.T) {
			clearConfigEnv(t)
			t.Setenv("AGENT_SKIP_TLS_VERIFY", value)
			cfg, err := Load(writeConfigFile(t, minimalConfig, 0o600))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Transport.SkipTLSVerify != want {
				t.Fatalf("AGENT_SKIP_TLS_VERIFY=%q read as %v, want %v", value, cfg.Transport.SkipTLSVerify, want)
			}
		})
	}
}

func TestLoad_RefusesNullWhereItWouldKeepTheDefault(t *testing.T) {
	for key, fragment := range map[string]string{
		"statsIntervalSec":          `"statsIntervalSec": null`,
		"updateCheckEnabled":        `"updateCheckEnabled": null`,
		"admin":                     `"admin": null`,
		"admin.maxConcurrent":       `"admin": {"maxConcurrent": null}`,
		"logging.level":             `"logging": {"level": null}`,
		"dirBrowse.smbProfiles.nas": `"dirBrowse": {"smbProfiles": {"nas": null}}`,
	} {
		t.Run(key, func(t *testing.T) {
			clearConfigEnv(t)
			path := writeConfigFile(t, required+`, `+fragment+`}`, 0o600)
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), key+" is null") {
				t.Fatalf("err = %v, want one naming %s", err, key)
			}
		})
	}
}

func TestLoad_NullListOrMapReadsAsEmpty(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, required+`, "admin": {"trustedSigners": null, "allowedCommands": null},
		"dirBrowse": {"smbProfiles": null}}`, 0o600)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Admin.TrustedSigners) != 0 || len(cfg.Admin.Allowed) != 0 || len(cfg.DirBrowse.SMBProfiles) != 0 {
		t.Errorf("null lists did not read as empty: %+v", cfg.Admin)
	}
}

// Empty lists, empty strings, zeros and false written in the file stay what
// they are, in memory and in the file, when the file is migrated around them.
func TestLoadAndMigrate_KeepsExplicitEmptyValues(t *testing.T) {
	clearConfigEnv(t)
	explicit := map[string]string{
		"updateCheckEnabled":               `false`,
		"admin.enableShell":                `false`,
		"admin.allowedCommands":            `[]`,
		"admin.allowlistMode":              `""`,
		"admin.trustedSigners":             `[]`,
		"admin.allowedCwds":                `[]`,
		"admin.commandToken":               `""`,
		"admin.rateLimitMax":               `0`,
		"admin.rateLimitWindowSec":         `0`,
		"logging.file":                     `""`,
		"shell.args":                       `[]`,
		"shell.idleTimeoutSec":             `0`,
		"shell.login":                      `false`,
		"shell.passwordless":               `[]`,
		"dirBrowse.allowedRoots":           `[]`,
		"dirBrowse.smbProfiles":            `{}`,
		"alerts.enabled":                   `false`,
		"alerts.categories":                `[]`,
		"directMode.allowedRoots":          `[]`,
		"directMode.oidc.machineInfoProbe": `false`,
		"telephony.companionAddr":          `""`,
		"connectivity.tcpTestPort":         `0`,
	}
	// Built as nested objects, so that each key is written once.
	file := map[string]any{"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token"}
	for key, value := range explicit {
		var v any
		if err := json.Unmarshal([]byte(value), &v); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(key, ".")
		obj := file
		for _, p := range parts[:len(parts)-1] {
			next, ok := obj[p].(map[string]any)
			if !ok {
				next = map[string]any{}
				obj[p] = next
			}
			obj = next
		}
		obj[parts[len(parts)-1]] = v
	}
	raw, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	path := writeConfigFile(t, string(raw), 0o600)

	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	// Missing keys were added, so the file was rewritten around the values.
	if !m.Rewritten || len(m.Changed) != 0 {
		t.Fatalf("Rewritten = %v, Changed = %v; want a rewrite that changes no value", m.Rewritten, m.Changed)
	}
	inMemory, err := encodeConfig(*cfg)
	if err != nil {
		t.Fatal(err)
	}
	var memory map[string]any
	if err := json.Unmarshal(inMemory, &memory); err != nil {
		t.Fatal(err)
	}
	migrated := readJSON(t, path)
	for key, value := range explicit {
		var want any
		if err := json.Unmarshal([]byte(value), &want); err != nil {
			t.Fatal(err)
		}
		if got, ok := lookup(migrated, key); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("file %s = %#v (present %v), want %s", key, got, ok, value)
		}
		if got, ok := lookup(memory, key); !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("in memory %s = %#v (present %v), want %s", key, got, ok, value)
		}
	}
}

// admin.requireToken with an empty admin.commandToken loaded, and then every
// admin_run was refused as unauthorized. Now the config is refused, naming
// both keys, and the file is left as it was.
func TestLoad_RefusesRequireTokenWithoutAToken(t *testing.T) {
	for name, admin := range map[string]string{
		"token absent": `{"requireToken": true}`,
		"token empty":  `{"requireToken": true, "commandToken": ""}`,
	} {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			path := writeConfigFile(t, required+`, "admin": `+admin+`}`, 0o600)
			before := mustRead(t, path)
			_, m, err := LoadAndMigrate(path)
			if err == nil || !strings.Contains(err.Error(), "admin.requireToken") || !strings.Contains(err.Error(), "admin.commandToken") {
				t.Fatalf("err = %v, want one naming admin.requireToken and admin.commandToken", err)
			}
			if m.Rewritten || string(mustRead(t, path)) != string(before) {
				t.Error("a refused config was rewritten")
			}
		})
	}
}

// handleAdminRun compares the token byte for byte without trimming, so a token
// of spaces is one a request can match: it is not empty. A token that is not
// required may be empty.
func TestLoad_AcceptsATokenWhereOneIsRequired(t *testing.T) {
	for name, tc := range map[string]struct {
		admin   string
		require bool
		token   string
	}{
		"required, set":        {`{"requireToken": true, "commandToken": "robin-token"}`, true, "robin-token"},
		"required, spaces":     {`{"requireToken": true, "commandToken": "  "}`, true, "  "},
		"not required, empty":  {`{"requireToken": false, "commandToken": ""}`, false, ""},
		"not required, absent": {`{}`, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			cfg, err := Load(writeConfigFile(t, required+`, "admin": `+tc.admin+`}`, 0o600))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Admin.RequireToken != tc.require || cfg.Admin.CommandToken != tc.token {
				t.Errorf("requireToken = %v, commandToken = %q; want %v, %q", cfg.Admin.RequireToken, cfg.Admin.CommandToken, tc.require, tc.token)
			}
		})
	}
}

// An unknown alerts.categories name matched no alert, silently hiding alerts.
// Now it is refused, naming its index and listing the names there are.
func TestLoad_RefusesAnUnknownAlertCategory(t *testing.T) {
	for name, tc := range map[string]struct {
		categories string
		key        string
		value      string
	}{
		"misspelt":        {`["oom", "kernel-panic"]`, "alerts.categories[1]", `"kernel-panic"`},
		"empty":           {`[""]`, "alerts.categories[0]", `""`},
		"surrounding gap": {`["disk_io", "oom", " thermal"]`, "alerts.categories[2]", `" thermal"`},
	} {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			path := writeConfigFile(t, required+`, "alerts": {"categories": `+tc.categories+`}}`, 0o600)
			before := mustRead(t, path)
			_, m, err := LoadAndMigrate(path)
			if err == nil || !strings.Contains(err.Error(), tc.key+": "+tc.value) {
				t.Fatalf("err = %v, want one naming %s: %s", err, tc.key, tc.value)
			}
			for _, known := range sysalerts.AllCategories() {
				if !strings.Contains(err.Error(), `"`+known+`"`) {
					t.Errorf("err = %v, does not list %q", err, known)
				}
			}
			if m.Rewritten || string(mustRead(t, path)) != string(before) {
				t.Error("a refused config was rewritten")
			}
		})
	}
}

// Every category sysalerts knows loads, in any case, as written.
func TestLoad_AcceptsEveryAlertCategory(t *testing.T) {
	all := sysalerts.AllCategories()
	listed := append([]string{"OOM", "Config"}, all...)
	raw, err := json.Marshal(listed)
	if err != nil {
		t.Fatal(err)
	}
	clearConfigEnv(t)
	cfg, err := Load(writeConfigFile(t, required+`, "alerts": {"categories": `+string(raw)+`}}`, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Alerts.Categories, listed) {
		t.Errorf("alerts.categories = %q, want %q", cfg.Alerts.Categories, listed)
	}
}
