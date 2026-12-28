package testutil

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/config"
)

// TempConfig creates a temporary config file with the given config data.
// Returns the file path and a cleanup function.
func TempConfig(t interface{ Cleanup(func()) }, cfg *config.Config) (string, func()) {
	tmpdir := t.(interface{ TempDir() string }).TempDir()
	path := filepath.Join(tmpdir, "agent-config.json")

	data, err := json.Marshal(cfg)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		panic(err)
	}

	return path, func() {
		_ = os.Remove(path)
	}
}

// Config returns the built-in defaults (config.Defaults) with a test
// identity: a config the loader would accept, for code under test to build
// from. Tests change the fields they are about on the returned value.
func Config(t testing.TB) *config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.ClientID = "test-client"
	cfg.ServerURL = "https://test.example.com"
	cfg.AuthToken = "test-token"
	// An agent that starts with the shared secret makes a key there.
	cfg.IdentityFile = filepath.Join(t.TempDir(), cfg.IdentityFile)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the default test config does not validate: %v", err)
	}
	return &cfg
}
