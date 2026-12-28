package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/identity"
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
	).Replace(body)

	dir := t.TempDir()
	path := filepath.Join(dir, "agent-config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// What `compute-agent pair` stores beside it.
	id, err := identity.New("node", "https://example.com:8443")
	if err != nil {
		t.Fatal(err)
	}
	id.Stage, id.ServerKey = identity.StageRegistered, id.Public()
	if err := id.Save(filepath.Join(dir, identity.FileName), ""); err != nil {
		t.Fatal(err)
	}
	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if want := defaultConfig().Transport.Path; cfg.Transport.Path != want {
		t.Errorf("transport.path = %q, want %q", cfg.Transport.Path, want)
	}
	// A key the agent does not read would be dropped on first start, so the
	// installer would be writing a setting that never takes effect.
	if len(m.Removed) != 0 {
		t.Errorf("install.sh writes keys the agent does not read: %v", m.Removed)
	}
}

// Runs the script's own functions on a temporary folder, with a stand-in for the agent. The
// parts that need root or change the system are never called.
func TestInstallScriptPairing(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash here")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	functions, _, found := strings.Cut(string(raw), "\n# Run main function\nmain ")
	if !found {
		t.Fatal("the call of main isn't where it was")
	}
	dir := t.TempDir()
	agent := "#!/bin/bash\nprintf '%s ' \"$@\" > \"$(dirname \"$0\")/args\"\ncat > \"$(dirname \"$0\")/stdin\"\n"
	if err := os.WriteFile(filepath.Join(dir, "compute-agent"), []byte(agent), 0o755); err != nil {
		t.Fatal(err)
	}
	script := func(commands string) string {
		t.Helper()
		file := filepath.Join(t.TempDir(), "script.sh")
		if err := os.WriteFile(file, []byte(functions+"\nAGENT_DIR='"+dir+"'\n"+commands), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bash, file).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	read := func(name string) string { raw, _ := os.ReadFile(filepath.Join(dir, name)); return string(raw) }
	const asks = "if is_registered; then echo yes; else echo no; fi\n"

	if out := script(asks); out != "no\n" {
		t.Errorf("an empty folder: %s", out)
	}
	script("create_config node https://example.com\npair_machine node https://example.com ABCDE-FGHJK\n")
	if got, want := read("args"), "pair https://example.com --name node --config "+dir+"/agent-config.json --code-file - "; got != want {
		t.Errorf("args %q, want %q", got, want)
	}
	if got := read("stdin"); got != "ABCDE-FGHJK\n" {
		t.Errorf("stdin %q", got)
	}
	if out := script(asks); out != "no\n" {
		t.Errorf("a config without identity: %s", out)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-config.json"), []byte(`{"authToken": "x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := script("create_config node https://example.com\n" + asks); !strings.HasSuffix(out, "yes\n") || read("agent-config.json") != `{"authToken": "x"}` {
		t.Errorf("a config from before: %s%s", out, read("agent-config.json"))
	}
}
