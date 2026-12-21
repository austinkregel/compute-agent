package directserver

import (
	"strings"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

func mustLog(t *testing.T) *logging.Logger {
	t.Helper()
	l, err := logging.New(logging.Options{Level: "error"})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// baseDirectConfig is the default config with direct mode set up as safely
// as New requires.
func baseDirectConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := testutil.Config(t)
	cfg.ClientID = "agent-1"
	cfg.DirectMode.Enabled = true
	cfg.DirectMode.ListenAddr = "127.0.0.1:7420"
	cfg.DirectMode.TLSCertFile = "/tmp/cert.pem"
	cfg.DirectMode.TLSKeyFile = "/tmp/key.pem"
	cfg.DirectMode.AllowedRoots = []string{"/home/dev/project"}
	cfg.DirectMode.OIDC.Issuer = "https://aut.hair"
	cfg.DirectMode.OIDC.Audience = "rebase-ide"
	return cfg
}

// New must refuse to start when a safety prerequisite is missing, rather than
// listening insecurely.
func TestServerNew_RefusesUnsafeConfig(t *testing.T) {
	log := mustLog(t)

	cases := map[string]func(*config.Config){
		"no listen addr": func(c *config.Config) { c.DirectMode.ListenAddr = "" },
		"no tls cert":    func(c *config.Config) { c.DirectMode.TLSCertFile = "" },
		"no tls key":     func(c *config.Config) { c.DirectMode.TLSKeyFile = "" },
		"no allowed roots": func(c *config.Config) {
			c.DirectMode.AllowedRoots = nil
			c.DirBrowse.AllowedRoots = nil
		},
		"plaintext issuer": func(c *config.Config) { c.DirectMode.OIDC.Issuer = "http://aut.hair" },
		"no audience":      func(c *config.Config) { c.DirectMode.OIDC.Audience = "" },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := baseDirectConfig(t)
			mutate(cfg)
			if _, err := New(cfg, log); err == nil {
				t.Fatalf("expected New to reject config (%s)", name)
			}
		})
	}
}

// Each of these was replaced by a default (directMode.maxConns by 4,
// directMode.maxUploadBytes by 100 MiB, directMode.oidc.probeIntervalSec by
// 60, directMode.oidc.requiredScope by "openid"; admin.maxConcurrent, read by
// each connection's shell runner, by 1). Now New refuses it, naming the key.
func TestServerNew_RefusesValuesItWouldHaveDefaulted(t *testing.T) {
	log := mustLog(t)
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"zero max conns", func(c *config.Config) { c.DirectMode.MaxConns = 0 }, "directMode.maxConns must be greater than 0, got 0"},
		{"zero max upload", func(c *config.Config) { c.DirectMode.MaxUploadBytes = 0 }, "directMode.maxUploadBytes must be greater than 0, got 0"},
		{"negative max upload", func(c *config.Config) { c.DirectMode.MaxUploadBytes = -1 }, "directMode.maxUploadBytes must be greater than 0, got -1"},
		{"zero probe interval", func(c *config.Config) { c.DirectMode.OIDC.ProbeIntervalSec = 0 }, "directMode.oidc.probeIntervalSec must be greater than 0, got 0"},
		{"empty required scope", func(c *config.Config) { c.DirectMode.OIDC.RequiredScope = "" }, "directMode.oidc.requiredScope must not be empty"},
		{"blank required scope", func(c *config.Config) { c.DirectMode.OIDC.RequiredScope = " " }, "directMode.oidc.requiredScope must not be empty"},
		{"zero admin max concurrent", func(c *config.Config) { c.Admin.MaxConcurrent = 0 }, "admin.maxConcurrent must be greater than 0, got 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseDirectConfig(t)
			tc.mutate(cfg)
			s, err := New(cfg, log)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %v, want one containing %q", err, tc.want)
			}
			if s != nil {
				t.Fatal("New returned a server along with the error")
			}
		})
	}
}

// The limits are taken as written.
func TestServerNew_UsesTheConfiguredLimits(t *testing.T) {
	cfg := baseDirectConfig(t)
	cfg.DirectMode.MaxConns = 2
	cfg.DirectMode.MaxUploadBytes = 1 << 10
	cfg.DirectMode.OIDC.ProbeIntervalSec = 7
	s, err := New(cfg, mustLog(t))
	if err != nil {
		t.Fatal(err)
	}
	if cap(s.sem) != 2 || s.maxBytes != 1<<10 || s.probeInterval != 7*time.Second {
		t.Fatalf("sem %d, maxBytes %d, probeInterval %s; want 2, 1024, 7s", cap(s.sem), s.maxBytes, s.probeInterval)
	}
}

func TestServerNew_AcceptsSafeConfig(t *testing.T) {
	if _, err := New(baseDirectConfig(t), mustLog(t)); err != nil {
		t.Fatalf("expected valid config to be accepted, got %v", err)
	}
}

func TestServerNew_FallsBackToDirBrowseRoots(t *testing.T) {
	cfg := baseDirectConfig(t)
	cfg.DirectMode.AllowedRoots = nil
	cfg.DirBrowse.AllowedRoots = []string{"/srv/work"}
	s, err := New(cfg, mustLog(t))
	if err != nil {
		t.Fatalf("expected fallback to DirBrowse roots, got %v", err)
	}
	if len(s.roots) != 1 || s.roots[0] != "/srv/work" {
		t.Fatalf("roots = %v", s.roots)
	}
}

func TestBearerFromHeader(t *testing.T) {
	cases := map[string]string{
		"Bearer abc.def.ghi": "abc.def.ghi",
		"bearer abc":         "abc",
		"Basic abc":          "",
		"":                   "",
		"Bearer ":            "",
	}
	for header, want := range cases {
		if got := bearerFromHeader(header); got != want {
			t.Fatalf("bearerFromHeader(%q) = %q, want %q", header, got, want)
		}
	}
}
