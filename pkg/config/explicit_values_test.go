package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// identity is minimalConfig without its closing brace, for adding keys.
const identity = `{"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token"`

func TestDefaultConfig_PassesValidate(t *testing.T) {
	if err := withDefaults(Config{ClientID: "c", ServerURL: "https://example.com", AuthToken: "t"}).Validate(); err != nil {
		t.Fatalf("the defaults do not validate: %v", err)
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
			path := writeConfigFile(t, identity+`, "admin": `+tc.admin+`}`, 0o600)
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
			path := writeConfigFile(t, identity+`, `+fragment+`}`, 0o600)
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
			path := writeConfigFile(t, identity+`, `+fragment+`}`, 0o600)
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), key+" is null") {
				t.Fatalf("err = %v, want one naming %s", err, key)
			}
		})
	}
}

func TestLoad_NullListOrMapReadsAsEmpty(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, identity+`, "admin": {"trustedSigners": null, "allowedCommands": null},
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
