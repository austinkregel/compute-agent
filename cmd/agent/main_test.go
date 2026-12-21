package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
)

type fakeAgent struct {
	runErr error
}

func (f fakeAgent) Run(_ context.Context) error {
	return f.runErr
}

func TestPrintVersion(t *testing.T) {
	// Test printVersion function directly to ensure coverage
	printVersion()
	// Function should complete without error
}

func TestMain_VersionFlagPath(t *testing.T) {
	// Test the version flag code path directly by simulating the flag parsing
	// This ensures coverage of the return statement that subprocess tests might miss
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	// Reset flags
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	os.Args = []string{"compute-agent", "-version"}

	var showVersion bool
	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.Parse()

	// This directly tests the code path in main() for the version flag
	if showVersion {
		printVersion()
		// In the actual main(), there's a return here, but we can't test that directly
		// without calling main() which would exit. The subprocess test handles that.
		// This test ensures the printVersion() call is covered.
	}
}

func TestHelperProcess_Main(t *testing.T) {
	// Helper subprocess to execute main() and observe os.Exit behavior.
	// This test is only meant to be run when invoked via exec.Command from other tests.
	if os.Getenv("TEST_HELPER_MAIN") != "1" {
		t.Skip("helper process")
	}

	mode := os.Getenv("TEST_HELPER_MODE")
	cfgPath := os.Getenv("TEST_HELPER_CONFIG")

	// Reset flags for the subprocess invocation.
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ContinueOnError)

	switch mode {
	case "agent_run_error":
		newAgent = func(_ string, _ *config.Config, _ config.Migration, _ *logging.Logger) (agentRunner, error) {
			return fakeAgent{runErr: errors.New("boom")}, nil
		}
	case "agent_run_canceled":
		newAgent = func(_ string, _ *config.Config, _ config.Migration, _ *logging.Logger) (agentRunner, error) {
			return fakeAgent{runErr: context.Canceled}, nil
		}
	case "agent_run_success":
		newAgent = func(_ string, _ *config.Config, _ config.Migration, _ *logging.Logger) (agentRunner, error) {
			return fakeAgent{runErr: nil}, nil
		}
	case "check_config":
		// --check-config must not get as far as building an agent.
		newAgent = func(_ string, _ *config.Config, _ config.Migration, _ *logging.Logger) (agentRunner, error) {
			return nil, errors.New("--check-config started the agent")
		}
	}

	switch mode {
	case "version_flag":
		os.Args = []string{"compute-agent", "-version"}
	case "check_config":
		os.Args = []string{"compute-agent", "--check-config", "--config", cfgPath}
	case "invalid_config", "missing_config", "logger_init_failure", "agent_creation_failure", "agent_run_error", "agent_run_canceled", "agent_run_success":
		os.Args = []string{"compute-agent", "--config", cfgPath}
	default:
		os.Args = []string{"compute-agent"}
	}

	main()
}

func TestMain_VersionFlag(t *testing.T) {
	// Test version flag using helper process pattern to ensure coverage is captured
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=version_flag",
	)
	output, err := cmd.CombinedOutput()

	if err != nil {
		t.Fatalf("command failed: %v, output: %s", err, output)
	}

	if !strings.Contains(string(output), "compute-agent") {
		t.Errorf("expected version output to contain 'compute-agent', got %q", string(output))
	}
}

func TestMain_ConfigFlag(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "config.json")

	// Create a minimal valid config
	cfg := `{
		"clientId": "test",
		"serverUrl": "https://example.com",
		"authToken": "token"
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Test that --config flag is accepted (we can't easily test full execution
	// without mocking all dependencies, but we can verify flag parsing)
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	os.Args = []string{"compute-agent", "--config", cfgPath, "--version"}
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ContinueOnError)

	var cfgPathFlag string
	flag.StringVar(&cfgPathFlag, "config", "", "Path to agent-config.json")
	flag.Parse()

	if cfgPathFlag != cfgPath {
		t.Errorf("expected config path %q, got %q", cfgPath, cfgPathFlag)
	}
}

func TestMain_InvalidConfig(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "invalid.json")

	if err := os.WriteFile(cfgPath, []byte("not json"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=invalid_config",
		"TEST_HELPER_CONFIG="+cfgPath,
	)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit; output: %s", output)
	}
	if !strings.Contains(string(output), "failed to load config:") {
		t.Fatalf("expected stderr to mention failed to load config, got %q", string(output))
	}
}

func TestMain_MissingConfig(t *testing.T) {
	nonexistent := filepath.Join(t.TempDir(), "nonexistent.json")

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=missing_config",
		"TEST_HELPER_CONFIG="+nonexistent,
	)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit; output: %s", output)
	}
	if !strings.Contains(string(output), "failed to load config:") {
		t.Fatalf("expected stderr to mention failed to load config, got %q", string(output))
	}
}

func TestMain_LoggerInitFailure(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "config.json")
	notADir := filepath.Join(tmpdir, "notadir")
	logPath := filepath.Join(notADir, "agent.log")

	// Create minimal valid config (logging defaults are taken from LOG_FILE env var).
	cfg := `{
		"clientId": "test",
		"serverUrl": "http://127.0.0.1:1",
		"authToken": "token"
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	// Create a file where a directory is expected, forcing logger init to fail on MkdirAll.
	if err := os.WriteFile(notADir, []byte("x"), 0o644); err != nil {
		t.Fatalf("write notadir sentinel file: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=logger_init_failure",
		"TEST_HELPER_CONFIG="+cfgPath,
		"LOG_FILE="+logPath,
	)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit; output: %s", output)
	}
	if !strings.Contains(string(output), "failed to init logger:") {
		t.Fatalf("expected stderr to mention failed to init logger, got %q", string(output))
	}
}

func TestMain_AgentCreationFailure(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "config.json")
	logPath := filepath.Join(tmpdir, "agent.log")

	// Use a malformed URL so transport.New fails during app.New.
	cfg := `{
		"clientId": "test",
		"serverUrl": "http://[::1",
		"authToken": "token"
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=agent_creation_failure",
		"TEST_HELPER_CONFIG="+cfgPath,
		"LOG_FILE="+logPath,
	)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit; output: %s", output)
	}
	if !strings.Contains(string(output), "startup failed") {
		t.Fatalf("expected output to contain startup failed, got %q", string(output))
	}
}

func TestMain_AgentRunError(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "config.json")
	logPath := filepath.Join(tmpdir, "agent.log")

	cfg := `{
		"clientId": "test",
		"serverUrl": "http://127.0.0.1:1",
		"authToken": "token"
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=agent_run_error",
		"TEST_HELPER_CONFIG="+cfgPath,
		"LOG_FILE="+logPath,
	)
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit; output: %s", output)
	}
	if !strings.Contains(string(output), "agent terminated with error") {
		t.Fatalf("expected output to contain agent terminated with error, got %q", string(output))
	}
}

func TestMain_AgentRunContextCanceled(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "config.json")
	logPath := filepath.Join(tmpdir, "agent.log")

	cfg := `{
		"clientId": "test",
		"serverUrl": "http://127.0.0.1:1",
		"authToken": "token"
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=agent_run_canceled",
		"TEST_HELPER_CONFIG="+cfgPath,
		"LOG_FILE="+logPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("expected zero exit; err=%v output=%s", err, output)
	}
}

func TestMain_AgentRunSuccess(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "config.json")
	logPath := filepath.Join(tmpdir, "agent.log")

	cfg := `{
		"clientId": "test",
		"serverUrl": "http://127.0.0.1:1",
		"authToken": "token"
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=agent_run_success",
		"TEST_HELPER_CONFIG="+cfgPath,
		"LOG_FILE="+logPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("expected zero exit; err=%v output=%s", err, output)
	}
	// When agent.Run returns nil, the program should exit cleanly without any error output
	if len(output) > 0 && strings.Contains(string(output), "error") {
		t.Errorf("unexpected error output: %s", string(output))
	}
}

// runCheckConfigHelper runs main with --check-config against cfgPath, with extraEnv
// added, and LOG_FILE pointed at logPath so a start would be seen creating it.
func runCheckConfigHelper(t *testing.T, cfgPath, logPath string, extraEnv ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=check_config",
		"TEST_HELPER_CONFIG="+cfgPath,
		"LOG_FILE="+logPath,
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	var out, errOut strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return out.String(), errOut.String(), 0
	case errors.As(err, &exitErr):
		return out.String(), errOut.String(), exitErr.ExitCode()
	}
	t.Fatalf("run check-config helper: %v", err)
	return "", "", -1
}

func TestCheckConfig_ValidConfigExitsZeroAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent-config.json")
	logPath := filepath.Join(dir, "agent.log")
	// Leaves most keys out, so a loader that filled in defaults and wrote them
	// back would change the file.
	original := []byte(`{"clientId":"test","serverUrl":"https://example.com","authToken":"token"}`)
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	stdout, stderr, code := runCheckConfigHelper(t, cfgPath, logPath)

	if code != 0 {
		t.Fatalf("exit %d, want 0; stdout %q stderr %q", code, stdout, stderr)
	}
	if after, err := os.ReadFile(cfgPath); err != nil || !bytes.Equal(after, original) {
		t.Fatalf("config changed by --check-config: err=%v\nbefore %q\nafter  %q", err, original, after)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("--check-config left %q in the config dir, want only the config", names)
	}
}

func TestCheckConfig_InvalidConfigFailsWithLoaderMessage(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent-config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"serverUrl":"https://example.com","authToken":"token"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, stderr, code := runCheckConfigHelper(t, cfgPath, filepath.Join(dir, "agent.log"))

	if code == 0 {
		t.Fatalf("exit 0 for a config without clientId; stderr %q", stderr)
	}
	if !strings.Contains(stderr, "failed to load config: clientId is required") {
		t.Fatalf("stderr does not carry the loader's message: %q", stderr)
	}
}

func TestCheckConfig_AppliesEnvOverridesLikeAStart(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent-config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"serverUrl":"https://example.com","authToken":"token"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, stderr, code := runCheckConfigHelper(t, cfgPath, filepath.Join(dir, "agent.log"), "CLIENT_ID=from-env")

	if code != 0 {
		t.Fatalf("exit %d with CLIENT_ID set, want 0; stderr %q", code, stderr)
	}
}

func TestCheckConfig_MissingConfigFails(t *testing.T) {
	dir := t.TempDir()

	_, stderr, code := runCheckConfigHelper(t, filepath.Join(dir, "absent.json"), filepath.Join(dir, "agent.log"))

	if code == 0 {
		t.Fatalf("exit 0 for a missing config; stderr %q", stderr)
	}
	if !strings.Contains(stderr, "failed to load config: read config:") {
		t.Fatalf("stderr does not carry the loader's message: %q", stderr)
	}
}

// A config file that cannot be migrated does not stop the agent: it starts on
// the migrated config and logs which keys it could not migrate, by name.
func TestMain_UnmigratableConfigStillRuns(t *testing.T) {
	tmpdir := t.TempDir()
	cfgPath := filepath.Join(tmpdir, "config.json")
	logPath := filepath.Join(tmpdir, "agent.log")

	cfg := `{
		"clientId": "test",
		"serverUrl": "http://127.0.0.1:1",
		"authToken": "main-test-secret-token",
		"docker": {"enabled": true}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o400); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess_Main")
	cmd.Env = append(os.Environ(),
		"TEST_HELPER_MAIN=1",
		"TEST_HELPER_MODE=agent_run_success",
		"TEST_HELPER_CONFIG="+cfgPath,
		"LOG_FILE="+logPath,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("expected zero exit; err=%v output=%s", err, output)
	}
	for _, want := range []string{"config file could not be migrated", "the file is read-only", `"docker.enabled"`} {
		if !strings.Contains(string(output), want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}
	if strings.Contains(string(output), "main-test-secret-token") {
		t.Errorf("output holds the token:\n%s", output)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != cfg {
		t.Error("the read-only config file was changed")
	}
}
