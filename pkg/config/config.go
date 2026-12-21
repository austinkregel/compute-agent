package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/austinkregel/compute-agent/pkg/cmdline"
	"github.com/austinkregel/compute-agent/pkg/fileops"
	"github.com/austinkregel/compute-agent/pkg/identity"
	"github.com/austinkregel/compute-agent/pkg/sysalerts"
	"github.com/austinkregel/compute-agent/pkg/terminal"
)

// What the agent does, for Config.Mode.
const (
	// ModeFull is everything the rest of the configuration allows.
	ModeFull = "full"
	// ModeReporting sends metrics, and refuses every command but the update of the agent.
	ModeReporting = "reporting"
)

// Config captures all runtime knobs for the Go agent.
type Config struct {
	ClientID  string `json:"clientId"`
	ServerURL string `json:"serverUrl"`
	// AuthToken is the secret that all machines from before docs/DEVICE-IDENTITY.md share. It
	// is only used to register this machine's own key, and not at all once that is done. Without
	// one the key is left out, so that a migration doesn't put it back.
	AuthToken string `json:"authToken,omitempty"`
	// IdentityFile holds this machine's key. Default: identity.json beside the config file.
	// A relative path counts from the config file's folder.
	IdentityFile string `json:"identityFile"`
	// Mode is ModeFull (default) or ModeReporting.
	Mode             string `json:"mode"`
	StatsIntervalSec int    `json:"statsIntervalSec"`
	// StatsIntervalBatterySec is used instead while the machine runs on battery. 0 is the same
	// as StatsIntervalSec.
	StatsIntervalBatterySec  int   `json:"statsIntervalBatterySec"`
	HeartbeatIntervalSec     int   `json:"heartbeatIntervalSec"`
	UpdateCheckEnabled       *bool `json:"updateCheckEnabled"`
	UpdateCheckIntervalHours int   `json:"updateCheckIntervalHours"`
	OpenHardwareMonitorPort  int   `json:"openHardwareMonitorPort"`
	// PongTimeoutSec controls when the agent should send proactive pings if idle.
	// The agent pings once traffic has been quiet for more than half this value.
	PongTimeoutSec int                `json:"pongTimeoutSec"`
	Connectivity   ConnectivityConfig `json:"connectivity"`
	Admin          AdminConfig        `json:"admin"`
	Transport      TransportConfig    `json:"transport"`
	Logging        LoggingConfig      `json:"logging"`
	Shell          ShellConfig        `json:"shell"`
	DirBrowse      DirBrowseConfig    `json:"dirBrowse"`
	Kiosk          KioskConfig        `json:"kiosk"`
	Alerts         AlertsConfig       `json:"alerts"`
	Variant        VariantConfig      `json:"variant"`
	DirectMode     DirectModeConfig   `json:"directMode"`
	Telephony      TelephonyConfig    `json:"telephony"`

	// These are set by Load.

	// Path is the file this was read from.
	Path string `json:"-"`
	// Identity is what IdentityFile holds, or nil when there is no such file.
	Identity *identity.Identity `json:"-"`
	// AuthTokenFromEnv says that AuthToken comes from the environment.
	AuthTokenFromEnv bool `json:"-"`
}

// Reporting tells whether this agent only sends metrics.
func (c *Config) Reporting() bool { return c.Mode == ModeReporting }

// DirectModeConfig configures the optional inbound listener that lets a trusted
// IDE client (the rebase desktop app) connect to the agent directly over a
// private network, bypassing the control plane. See "Direct mode" in README.md.
//
// SAFETY: this is the agent's only inbound, network-facing surface. It is
// disabled by default and refuses to start unless TLS, OIDC, allowed roots, and
// an explicit bind address are all configured. It exposes ONLY file and shell
// operations (a strict subset of the control-plane command set) and confines
// every path to AllowedRoots.
type DirectModeConfig struct {
	// Enabled starts the inbound WSS listener. Default false.
	Enabled bool `json:"enabled"`
	// ListenAddr is the bind address, e.g. "100.64.0.5:7420". Bind to the VPN
	// interface; there is intentionally no default (refuses to start if empty).
	ListenAddr string `json:"listenAddr"`
	// TLSCertFile / TLSKeyFile are required — the listener never serves plaintext.
	TLSCertFile string `json:"tlsCertFile"`
	TLSKeyFile  string `json:"tlsKeyFile"`
	// AllowedRoots confines file/dir operations. If empty, falls back to
	// DirBrowse.AllowedRoots; if both are empty the listener refuses to start.
	AllowedRoots []string `json:"allowedRoots"`
	// MaxConns caps concurrent authenticated connections (default 4).
	MaxConns int `json:"maxConns"`
	// MaxUploadBytes caps a single file upload (default 100 MiB).
	MaxUploadBytes int64 `json:"maxUploadBytes"`
	// AdvertiseAddr is the routable host:port the IDE should dial for a direct
	// (P2P) connection, when it differs from ListenAddr (e.g. a VPN address vs a
	// 0.0.0.0 bind). If empty, ListenAddr is advertised. Surfaced to the IDE via
	// the control plane's client_list so it can attempt a direct connection.
	AdvertiseAddr string `json:"advertiseAddr"`
	// PublicCert indicates the TLS cert chains to a public CA (e.g. a
	// *.kregel.host wildcard), so the IDE should validate against system roots
	// rather than pinning the leaf fingerprint. Defaults to false (self-signed →
	// the IDE pins the advertised fingerprint).
	PublicCert bool `json:"publicCert"`
	// OIDC configures token verification against the issuer.
	OIDC DirectOIDCConfig `json:"oidc"`
}

// DirectOIDCConfig configures Machine Token verification for direct mode.
type DirectOIDCConfig struct {
	// Issuer is the OIDC issuer base URL (e.g. "https://aut.hair").
	Issuer string `json:"issuer"`
	// Audience is the rebase-ide machine client_id; incoming tokens must carry
	// exactly this aud. Required.
	Audience string `json:"audience"`
	// RequiredScope must be present in the token (default "openid").
	RequiredScope string `json:"requiredScope"`
	// MachineInfoProbe enables the /api/machine-info revocation probe (default true).
	MachineInfoProbe bool `json:"machineInfoProbe"`
	// ProbeIntervalSec re-checks revocation while connected (default 60).
	ProbeIntervalSec int `json:"probeIntervalSec"`
}

// TelephonyConfig configures the bridge to the Android companion app (see
// app/README.md) for phone-class agents. Disabled by default — this only
// makes sense on a device running the companion app alongside the agent.
type TelephonyConfig struct {
	// Enabled connects to the companion app's local IPC endpoint at startup.
	Enabled bool `json:"enabled"`
	// CompanionAddr is the companion app's loopback address. Default
	// "127.0.0.1:47800" (see CompanionService.PORT in the Android app).
	CompanionAddr string `json:"companionAddr"`
	// CompanionToken is the pairing token shown in the companion app's UI on
	// first launch — a shared secret for the loopback connection, not a
	// network-facing credential (defense in depth against another app on the
	// device connecting to the socket).
	CompanionToken string `json:"companionToken"`
}

// KioskConfig controls the optional kiosk mode (fullscreen WebView display).
type KioskConfig struct {
	// Enabled starts the kiosk subsystem. Requires the kiosk variant binary.
	Enabled bool `json:"enabled"`
	// ListenAddr is the address for the local kiosk HTTP/WS server (default "127.0.0.1:0" for ephemeral port).
	ListenAddr string `json:"listenAddr"`
	// Fullscreen opens the WebView in fullscreen mode (default false).
	Fullscreen bool `json:"fullscreen"`
	// DefaultKind is what the kiosk displays on a cold start, before any
	// dashboard has set content and when no content was persisted by a
	// previous run: "page" (default), "dashboard", or "blank".
	DefaultKind string `json:"defaultKind"`
	// DefaultLayout names the page layout used when DefaultKind is "page".
	// Defaults to "system" — a 3x2 grid of CPU, memory, battery, disk,
	// network, and system health.
	DefaultLayout string `json:"defaultLayout"`
}

// AgentVariant specifies which binary variant is running or desired.
type AgentVariant string

const (
	// VariantHeadless is the default variant without kiosk/GUI support.
	VariantHeadless AgentVariant = "headless"
	// VariantKiosk is the variant with kiosk/GUI support (requires CGO and GUI libraries).
	VariantKiosk AgentVariant = "kiosk"
)

// VariantConfig tracks the current and desired agent binary variant.
type VariantConfig struct {
	// Current is the variant of the currently running binary (detected at startup).
	// This is informational and not persisted.
	Current AgentVariant `json:"-"`
	// Desired is the preferred variant. If different from Current, the agent will
	// attempt to switch on the next update or when explicitly requested.
	Desired AgentVariant `json:"desired"`
	// LastSwitchError records the error from the most recent failed variant switch.
	LastSwitchError string `json:"lastSwitchError,omitempty"`
	// LastSwitchAttempt is the RFC3339 timestamp of the last switch attempt.
	LastSwitchAttempt string `json:"lastSwitchAttempt,omitempty"`
}

// AlertsConfig controls OS-level alert monitoring (kernel panics, segfaults, OOM, etc.).
type AlertsConfig struct {
	// Enabled enables OS alert collection. Default: true on Linux.
	Enabled bool `json:"enabled"`
	// ScanIntervalSec is how often to scan for new alerts. Default: 300 (5 minutes).
	ScanIntervalSec int `json:"scanIntervalSec"`
	// MaxAlerts is the maximum number of alerts to retain. Default: 50.
	MaxAlerts int `json:"maxAlerts"`
	// LookbackHours is how far back to scan on startup. Default: 24.
	LookbackHours int `json:"lookbackHours"`
	// Categories filters to specific alert categories. Empty means all. Each
	// entry must be one of sysalerts.AllCategories, in any case.
	Categories []string `json:"categories"`
}

// DirBrowseConfig controls directory browsing behavior (RFC-0002).
type DirBrowseConfig struct {
	// AllowedRoots restricts which local paths may be listed.
	// If empty, directory browsing is unrestricted (subject to validation).
	AllowedRoots []string `json:"allowedRoots"`

	// SSHHostKeyPolicy controls how SSH host keys are verified for remote browsing.
	// Supported values:
	// - "known_hosts" (default): verify against ~/.ssh/known_hosts
	// - "insecure_accept_any": accept any host key (unsafe; explicit opt-in)
	SSHHostKeyPolicy string `json:"sshHostKeyPolicy"`

	// SMBProfiles stores credentials for SMB browsing. Requests reference a profile by name.
	SMBProfiles map[string]SMBProfile `json:"smbProfiles"`
}

type SMBProfile struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Domain   string `json:"domain"`
}

// ConnectivityConfig governs liveness probes (DNS + TCP).
type ConnectivityConfig struct {
	DNSTestHost string `json:"dnsTestHost"`
	TCPTestHost string `json:"tcpTestHost"`
	TCPTestPort int    `json:"tcpTestPort"`
}

// Allowlist trust models for AdminConfig.AllowlistMode.
const (
	// AllowlistModeMerge (default) unions the control-plane allowlist with the
	// agent's local allowedCommands — local entries are always honored and the
	// CP can only add. This keeps a local floor the CP can't shrink.
	AllowlistModeMerge = "merge"
	// AllowlistModeCPAuthoritative makes the control-plane allowlist the sole
	// source of truth: a push replaces the local list entirely, so a locked-down
	// fleet can centrally tighten an over-permissive local config.
	AllowlistModeCPAuthoritative = "cp-authoritative"
)

// AdminConfig validates remote command guardrails.
type AdminConfig struct {
	EnableShell bool     `json:"enableShell"`
	Allowed     []string `json:"allowedCommands"`

	// AllowlistMode controls how a pushed control-plane allowlist combines with
	// Allowed: "merge" (default) unions them; "cp-authoritative" replaces the
	// local list with the CP's. Empty is treated as "merge".
	AllowlistMode string `json:"allowlistMode"`

	// TrustedSigners are minisign public keys (base64, optionally "minisign:"-
	// prefixed). A command whose argv[0] is a file carrying a valid detached
	// minisign signature (`<path>.minisig`) from one of these keys is permitted
	// regardless of the command allowlist — this is how a first-party, signed
	// tool (e.g. the Crucible indexer) runs without the operator listing it. The
	// trust is in the signature, verified against these pinned keys. Empty
	// disables signature-based trust entirely.
	TrustedSigners []string `json:"trustedSigners"`

	// SignatureTrustStrict, when true, ignores TrustedSigners so the command
	// allowlist is the sole authority (for a locked-down fleet).
	SignatureTrustStrict bool `json:"signatureTrustStrict"`

	// AllowedCwds restricts server-provided working directories for admin_run.
	// If empty, any request specifying a Cwd will be rejected.
	AllowedCwds []string `json:"allowedCwds"`

	MaxConcurrent      int    `json:"maxConcurrent"`
	DefaultTimeoutSec  int    `json:"defaultTimeoutSec"`
	RequireToken       bool   `json:"requireToken"`
	CommandToken       string `json:"commandToken"`
	RateLimitMax       int    `json:"rateLimitMax"`
	RateLimitWindowSec int    `json:"rateLimitWindowSec"`
}

// TransportConfig controls TLS and socket path options.
type TransportConfig struct {
	SkipTLSVerify bool   `json:"skipTlsVerify"`
	Path          string `json:"path"`

	// MaxClockSkewSec is the maximum allowed clock difference (in seconds)
	// between server and agent for signed command verification.
	// Default: 300 (5 minutes).
	// Note: Command signing is mandatory and cannot be disabled.
	MaxClockSkewSec int `json:"maxClockSkewSec"`
}

// LoggingConfig describes log destination and verbosity.
type LoggingConfig struct {
	FilePath string `json:"file"`
	Level    string `json:"level"`
}

// ShellConfig customizes the interactive shell command.
type ShellConfig struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`

	// IdleTimeoutSec closes interactive shell sessions after this many seconds without
	// any activity (input/output/resize). Defaults to 60.
	IdleTimeoutSec int `json:"idleTimeoutSec"`

	// Login lets terminals be opened on the system's login program, for an account the
	// request names. It also needs admin.enableShell and, except on macOS, an agent running
	// as root. They have no idle timeout, and outlive the agent. Defaults to true.
	Login bool `json:"login"`

	// Passwordless names the accounts whose login terminals open without asking for the
	// password. Whoever may open terminals through the control plane gets into these, as
	// they do into the agent's own shell. Defaults to none. An agent on macOS that isn't
	// root can only do this for its own account, and always does.
	Passwordless []string `json:"passwordless"`
}

// DefaultPath returns the config path honoring CLIENT_CONFIG_PATH.
func DefaultPath() string {
	if override := os.Getenv("CLIENT_CONFIG_PATH"); override != "" {
		return override
	}
	return filepath.Join(".", "agent-config.json")
}

// Load reads the config file, deep-merges it over the built-in defaults,
// applies env overrides, and validates the result. It never writes the file;
// LoadAndMigrate is Load plus bringing the file up to date.
//
// Because we unmarshal the user's JSON into a pre-populated struct, any
// fields absent from the file keep their default values. This prevents
// configuration drift when new fields are added across releases.
func Load(path string) (*Config, error) {
	cfg, _, err := load(path)
	return cfg, err
}

func load(path string) (*Config, loadedFile, error) {
	cfg, file, err := read(path)
	if err != nil {
		return nil, loadedFile{}, err
	}
	if cfg.Identity, err = identity.Load(cfg.IdentityFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, loadedFile{}, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, loadedFile{}, err
	}
	return cfg, file, nil
}

// Read is Load without the machine's identity, and without checking that the agent can run with
// what the file says.
func Read(path string) (*Config, error) {
	cfg, _, err := read(path)
	return cfg, err
}

// ReadMissing is what Read gives for a file that says nothing.
func ReadMissing(path string) (*Config, error) {
	cfg, _, err := parse(path, []byte("{}"))
	return cfg, err
}

func read(path string) (*Config, loadedFile, error) {
	raw, version, err := readVersion(path)
	if err != nil {
		return nil, loadedFile{}, fmt.Errorf("read config: %w", err)
	}
	cfg, migrated, err := parse(path, raw)
	if err != nil {
		return nil, loadedFile{}, err
	}
	return cfg, loadedFile{raw: raw, version: version, migrated: migrated}, nil
}

// readVersion reads a file, and gives the fileops.Version of what it read.
func readVersion(path string) (raw []byte, version string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	raw, err = io.ReadAll(f)
	return raw, fileops.Version(info), err
}

// parse gives the config that raw is, and what a migrated file holds.
func parse(path string, raw []byte) (*Config, []byte, error) {
	cfg := defaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, fmt.Errorf("parse config: %w", err)
	}
	// Unmarshal leaves a field's default in place for a null, which would
	// pass the default off as the file's value.
	if err := rejectNulls(raw); err != nil {
		return nil, nil, err
	}
	// A revoked release key gives way to its successor, in memory and, by
	// migration, in the file.
	signers, _, err := rotateRevokedSigners(cfg.Admin.TrustedSigners)
	if err != nil {
		return nil, nil, err
	}
	cfg.Admin.TrustedSigners = signers
	// What a migrated file holds: the file over the defaults, taken before
	// anything from the environment or derived from other fields is applied.
	migrated, err := encodeConfig(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("encode config: %w", err)
	}
	if err := cfg.applyEnvOverrides(); err != nil {
		return nil, nil, fmt.Errorf("environment: %w", err)
	}
	cfg.applyPostMerge()
	cfg.Path = path
	if !filepath.IsAbs(cfg.IdentityFile) {
		cfg.IdentityFile = filepath.Join(filepath.Dir(path), cfg.IdentityFile)
	}
	return &cfg, migrated, nil
}

// Validate ensures the minimum viable fields are set, and that no value is one
// the agent could only run on by putting a default in its place: such a value
// is refused, naming its key, never replaced.
func (c *Config) Validate() error {
	switch {
	case strings.TrimSpace(c.ClientID) == "":
		return errors.New("clientId is required")
	case strings.TrimSpace(c.ServerURL) == "":
		return errors.New("serverUrl is required")
	case c.Mode != "" && c.Mode != ModeFull && c.Mode != ModeReporting:
		return fmt.Errorf("mode %q is unknown: it takes %q or %q", c.Mode, ModeFull, ModeReporting)
	}
	registered := c.Identity != nil && c.Identity.Stage != identity.StageNew
	if !registered && strings.TrimSpace(c.AuthToken) == "" {
		return errors.New("this machine isn't registered with a control plane: run `compute-agent pair <server>` with a pairing code from its dashboard")
	}
	// The server knows the machine's key under one name only.
	if registered && c.Identity.Name != c.ClientID {
		return fmt.Errorf("clientId is %q, but this machine is registered as %q: change clientId (or CLIENT_ID) back, or pair again with --replace", c.ClientID, c.Identity.Name)
	}
	for _, account := range c.Shell.Passwordless {
		if err := terminal.CheckAccount(account); err != nil {
			return fmt.Errorf("shell.passwordless: %w", err)
		}
		if strings.Contains(account, "*") {
			return fmt.Errorf("shell.passwordless: %q is a pattern; it takes the names of accounts", account)
		}
	}
	return c.validateValues()
}

// validateValues refuses values that the code reading them would otherwise
// replace by a default, or could not run on at all.
func (c *Config) validateValues() error {
	for _, f := range []struct {
		key   string
		value int64
	}{
		{"statsIntervalSec", int64(c.StatsIntervalSec)},
		{"heartbeatIntervalSec", int64(c.HeartbeatIntervalSec)},
		{"pongTimeoutSec", int64(c.PongTimeoutSec)},
		{"updateCheckIntervalHours", int64(c.UpdateCheckIntervalHours)},
		{"admin.maxConcurrent", int64(c.Admin.MaxConcurrent)},
		{"admin.defaultTimeoutSec", int64(c.Admin.DefaultTimeoutSec)},
		{"transport.maxClockSkewSec", int64(c.Transport.MaxClockSkewSec)},
		{"alerts.scanIntervalSec", int64(c.Alerts.ScanIntervalSec)},
		{"alerts.maxAlerts", int64(c.Alerts.MaxAlerts)},
		{"alerts.lookbackHours", int64(c.Alerts.LookbackHours)},
		{"directMode.maxConns", int64(c.DirectMode.MaxConns)},
		{"directMode.maxUploadBytes", c.DirectMode.MaxUploadBytes},
		{"directMode.oidc.probeIntervalSec", int64(c.DirectMode.OIDC.ProbeIntervalSec)},
	} {
		if f.value <= 0 {
			return fmt.Errorf("%s must be greater than 0, got %d", f.key, f.value)
		}
	}
	for _, f := range []struct {
		key   string
		value int
		what  string
	}{
		{"statsIntervalBatterySec", c.StatsIntervalBatterySec, "0 is the same as statsIntervalSec"},
		{"admin.rateLimitMax", c.Admin.RateLimitMax, "0 turns rate limiting off"},
		{"shell.idleTimeoutSec", c.Shell.IdleTimeoutSec, "0 keeps idle shells open"},
	} {
		if f.value < 0 {
			return fmt.Errorf("%s must not be negative (%s), got %d", f.key, f.what, f.value)
		}
	}
	if c.Admin.RateLimitMax > 0 && c.Admin.RateLimitWindowSec <= 0 {
		return fmt.Errorf("admin.rateLimitWindowSec must be greater than 0 while admin.rateLimitMax is set, got %d", c.Admin.RateLimitWindowSec)
	}
	// handleAdminRun refuses every admin_run when the token it requires is
	// empty. It compares the token byte for byte, untrimmed, so only "" is
	// empty: a token of spaces is one a request can carry.
	if c.Admin.RequireToken && c.Admin.CommandToken == "" {
		return errors.New("admin.requireToken is true but admin.commandToken is empty, so every admin_run would be refused as unauthorized; set admin.commandToken, or set admin.requireToken to false")
	}
	// An unknown name matches no alert, so the list would hide alerts its
	// author meant to see. Compared as sysalerts matches the list.
	for i, name := range c.Alerts.Categories {
		if !sysalerts.KnownCategory(name) {
			return fmt.Errorf("alerts.categories[%d]: %q is not one of %q (case does not matter; surrounding space does)", i, name, sysalerts.AllCategories())
		}
	}
	// net.Listen reads an empty address as every interface on a random port;
	// whoever wants that writes it ("0.0.0.0:0"), so empty is never a guess.
	if strings.TrimSpace(c.Kiosk.ListenAddr) == "" {
		return errors.New(`kiosk.listenAddr must not be empty (an empty address listens on every interface; write "0.0.0.0:<port>" for that, or "127.0.0.1:0" for the local default)`)
	}
	// A signer the runner cannot read would leave the host trusting fewer keys
	// than its file lists; pkg/admin refuses it too, and this names it at load.
	for i, entry := range c.Admin.TrustedSigners {
		if _, ok, err := ParseSigner(entry); err != nil || !ok {
			reason := "it is empty"
			if err != nil {
				reason = err.Error()
			}
			return fmt.Errorf("admin.trustedSigners[%d] is not a minisign public key: %s", i, reason)
		}
	}
	// An entry the runner cannot read as a command would leave the host
	// permitting fewer commands than its file lists; pkg/admin refuses it
	// too, and this names it at load. Read as pkg/admin reads it: surrounding
	// space trimmed first. A blank entry names no command, so it neither
	// widens nor narrows the list.
	for i, entry := range c.Admin.Allowed {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		argv, err := cmdline.Split(entry)
		if err != nil {
			return fmt.Errorf("admin.allowedCommands[%d] %q cannot be read as a command: %v", i, entry, err)
		}
		if len(argv) == 0 {
			return fmt.Errorf("admin.allowedCommands[%d] %q names no command", i, entry)
		}
	}
	if c.OpenHardwareMonitorPort < 1 || c.OpenHardwareMonitorPort > 65535 {
		return fmt.Errorf("openHardwareMonitorPort must be a port number (1-65535), got %d", c.OpenHardwareMonitorPort)
	}
	for _, f := range []struct{ key, value string }{
		{"transport.path", c.Transport.Path},
		{"kiosk.defaultLayout", c.Kiosk.DefaultLayout},
		{"directMode.oidc.requiredScope", c.DirectMode.OIDC.RequiredScope},
	} {
		if strings.TrimSpace(f.value) == "" {
			return fmt.Errorf("%s must not be empty", f.key)
		}
	}
	for _, f := range []struct {
		key     string
		value   string
		allowed []string
	}{
		// Empty is documented as merge, which is also the default.
		{"admin.allowlistMode", c.Admin.AllowlistMode, []string{"", AllowlistModeMerge, AllowlistModeCPAuthoritative}},
		// As pkg/logging reads it: case and surrounding space do not matter.
		{"logging.level", strings.ToLower(strings.TrimSpace(c.Logging.Level)), []string{"debug", "info", "warn", "warning", "error"}},
		// As pkg/dirbrowse reads it: surrounding space does not matter.
		{"dirBrowse.sshHostKeyPolicy", strings.TrimSpace(c.DirBrowse.SSHHostKeyPolicy), []string{"known_hosts", "insecure_accept_any"}},
		{"kiosk.defaultKind", c.Kiosk.DefaultKind, []string{"page", "dashboard", "blank"}},
	} {
		if !slices.Contains(f.allowed, f.value) {
			return fmt.Errorf("%s: %q is not one of %q", f.key, f.value, f.allowed)
		}
	}
	return nil
}

// Defaults returns the built-in defaults: the value each key takes when a
// config file leaves it out. It holds no clientId, serverUrl or authToken,
// which have no default. Code that builds a Config rather than loading one
// starts from here, so that it runs on the values a loaded config would.
func Defaults() Config {
	return defaultConfig()
}

// defaultConfig returns a Config pre-populated with all built-in defaults.
// Load() unmarshals the user's JSON file into this struct, so any fields
// not present in the file keep their default values automatically.
func defaultConfig() Config {
	enabled := true
	shellCmd := "/bin/bash"
	shellArgs := []string{"-l"}
	if runtime.GOOS == "windows" {
		shellCmd = "cmd.exe"
		shellArgs = []string{"/Q"}
	}

	return Config{
		IdentityFile:             identity.FileName,
		Mode:                     ModeFull,
		StatsIntervalSec:         60,
		HeartbeatIntervalSec:     20,
		UpdateCheckEnabled:       &enabled,
		UpdateCheckIntervalHours: 12,
		OpenHardwareMonitorPort:  8085,
		PongTimeoutSec:           90,
		Connectivity: ConnectivityConfig{
			TCPTestPort: 53,
		},
		Admin: AdminConfig{
			MaxConcurrent:     1,
			DefaultTimeoutSec: 30,
			// Used only once rateLimitMax is above 0.
			RateLimitWindowSec: 60,
			// The Crucible release signing key (see ReleaseKey). Overridable
			// per host via the config file's admin.trustedSigners.
			TrustedSigners: []string{ReleaseKey},
		},
		Transport: TransportConfig{
			Path:            "/ws/agent",
			MaxClockSkewSec: 300,
		},
		Shell: ShellConfig{
			Command:        shellCmd,
			Args:           shellArgs,
			IdleTimeoutSec: 60,
			Login:          true,
		},
		Logging: LoggingConfig{
			FilePath: filepath.Join(".", "agent.log"),
			Level:    "info",
		},
		DirBrowse: DirBrowseConfig{
			SSHHostKeyPolicy: "known_hosts",
			SMBProfiles:      map[string]SMBProfile{},
		},
		Kiosk: KioskConfig{
			ListenAddr:    "127.0.0.1:0",
			DefaultKind:   "page",
			DefaultLayout: "system",
		},
		DirectMode: DirectModeConfig{
			MaxConns:       4,
			MaxUploadBytes: 100 << 20, // 100 MiB
			OIDC: DirectOIDCConfig{
				RequiredScope:    "openid",
				MachineInfoProbe: true,
				ProbeIntervalSec: 60,
			},
		},
		Alerts: AlertsConfig{
			Enabled:         runtime.GOOS == "linux",
			ScanIntervalSec: 300,
			MaxAlerts:       50,
			LookbackHours:   24,
		},
		Variant: VariantConfig{
			Desired: VariantHeadless,
		},
		Telephony: TelephonyConfig{
			CompanionAddr: "127.0.0.1:47800",
		},
	}
}

// applyPostMerge handles cross-field dependencies that can't be expressed as
// simple static defaults (e.g., one field's default depends on another's value).
func (c *Config) applyPostMerge() {
	if c.Mode == "" {
		c.Mode = ModeFull
	}
	if c.IdentityFile == "" {
		c.IdentityFile = identity.FileName
	}

	// LOG_FILE env var overrides when no explicit file path was provided
	if env := os.Getenv("LOG_FILE"); env != "" {
		c.Logging.FilePath = env
	}

	// Ensure SMBProfiles map is never nil (slice/map zero-values from JSON "null")
	if c.DirBrowse.SMBProfiles == nil {
		c.DirBrowse.SMBProfiles = map[string]SMBProfile{}
	}
}

// applyEnvOverrides lays the environment's overrides over the file. A
// variable that is set but cannot be read as its setting's type is an error
// naming it: dropping it would leave the agent running on a value nobody chose.
func (c *Config) applyEnvOverrides() error {
	var errs []error
	envInt := func(name string, dst *int) {
		if v := os.Getenv(name); v != "" {
			n, err := parseInt(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s=%q is not a whole number", name, v))
				return
			}
			*dst = n
		}
	}
	envBool := func(name string, set func(bool)) {
		if v := os.Getenv(name); v != "" {
			b, ok := parseEnvBool(v)
			if !ok {
				errs = append(errs, fmt.Errorf("%s=%q is not true or false (use true/false, 1/0, yes/no or on/off)", name, v))
				return
			}
			set(b)
		}
	}

	if v := os.Getenv("CLIENT_ID"); v != "" {
		c.ClientID = v
	}
	if v := os.Getenv("SERVER_URL"); v != "" {
		c.ServerURL = v
	}
	if v := os.Getenv("AUTH_TOKEN"); v != "" {
		c.AuthToken = v
		c.AuthTokenFromEnv = true
	}
	if v := os.Getenv("AGENT_IDENTITY_FILE"); v != "" {
		c.IdentityFile = v
	}
	if v := os.Getenv("AGENT_MODE"); v != "" {
		c.Mode = v
	}
	envInt("STATS_INTERVAL_SEC", &c.StatsIntervalSec)
	envInt("STATS_INTERVAL_BATTERY_SEC", &c.StatsIntervalBatterySec)
	envInt("HEARTBEAT_INTERVAL_SEC", &c.HeartbeatIntervalSec)
	envInt("UPDATE_CHECK_INTERVAL_HOURS", &c.UpdateCheckIntervalHours)
	envBool("UPDATE_CHECK_ENABLED", func(b bool) { c.UpdateCheckEnabled = &b })
	envInt("PONG_TIMEOUT_SEC", &c.PongTimeoutSec)
	envInt("OHM_PORT", &c.OpenHardwareMonitorPort)
	if v := os.Getenv("ADMIN_ALLOWED_COMMANDS"); v != "" {
		c.Admin.Allowed = strings.Split(v, ",")
	}
	envBool("AGENT_SKIP_TLS_VERIFY", func(b bool) { c.Transport.SkipTLSVerify = b })
	envBool("AGENT_LOGIN_ENABLED", func(b bool) { c.Shell.Login = b })
	if v := os.Getenv("AGENT_LOGIN_PASSWORDLESS"); v != "" {
		c.Shell.Passwordless = strings.Split(v, ",")
		for i, account := range c.Shell.Passwordless {
			c.Shell.Passwordless[i] = strings.TrimSpace(account)
		}
	}
	return errors.Join(errs...)
}

// parseEnvBool reads the spellings docker/entrypoint.sh's to_bool accepts,
// case-insensitively, so a variable the entrypoint renders into the file is
// read the same way when the agent applies it as an override.
func parseEnvBool(val string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}

func parseInt(val string) (int, error) {
	return strconv.Atoi(strings.TrimSpace(val))
}
