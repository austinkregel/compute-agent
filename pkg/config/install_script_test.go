package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The config install.sh writes is the first one a new machine runs, so it has
// to connect to the control plane and be able to accept commands.
func TestInstallScriptConfigIsUsable(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	_, rest, found := strings.Cut(string(script), "cat > \"$config_file\" <<EOF\n")
	if !found {
		t.Fatal("config heredoc not found in install.sh")
	}
	body, _, found := strings.Cut(rest, "\nEOF\n")
	if !found {
		t.Fatal("end of config heredoc not found in install.sh")
	}
	body = strings.NewReplacer(
		"${client_id}", "node",
		"${server_url}", "https://example.com:8443/",
		"${auth_token}", "token",
	).Replace(body)

	path := filepath.Join(t.TempDir(), "agent-config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if want := defaultConfig().Transport.Path; cfg.Transport.Path != want {
		t.Errorf("transport.path = %q, want %q", cfg.Transport.Path, want)
	}
	if cfg.Admin.RequireToken && cfg.Admin.CommandToken == "" {
		t.Error("requireToken with an empty commandToken rejects every admin_run")
	}
}
