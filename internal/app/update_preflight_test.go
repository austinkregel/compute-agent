package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
)

// fakeReleaseEnv makes this test binary stand in for a downloaded release:
// the preflight tests copy it into place as the "new" binary and run it with
// this variable set (through the env the preflight is given), so no network,
// shell or separately built binary is involved.
const fakeReleaseEnv = "COMPUTE_AGENT_TEST_FAKE_RELEASE"

// fakeReleaseWantConfigEnv names the config path the fake expects after
// --config; any other argv makes it exit 2.
const fakeReleaseWantConfigEnv = "COMPUTE_AGENT_TEST_FAKE_RELEASE_CONFIG"

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeReleaseEnv); mode != "" {
		os.Exit(runFakeRelease(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func runFakeRelease(mode string, args []string) int {
	want := []string{"--check-config", "--config", os.Getenv(fakeReleaseWantConfigEnv)}
	if strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		fmt.Fprintf(os.Stderr, "fake release: argv %q, want %q\n", args, want)
		return 2
	}
	switch mode {
	case "accept":
		return 0
	case "refuse":
		fmt.Fprintln(os.Stderr, "failed to load config: clientId is required")
		return 1
	case "noisy":
		fmt.Fprint(os.Stderr, strings.Repeat("x", 3*preflightStderrLimit))
		return 1
	case "hang":
		time.Sleep(time.Minute)
		return 0
	}
	fmt.Fprintf(os.Stderr, "fake release: unknown mode %q\n", mode)
	return 2
}

// preflightFixture lays out a running executable and a downloaded binary the
// way trySelfUpdate has them just before installVerified.
type preflightFixture struct {
	exePath    string
	exeBytes   []byte
	newBinPath string
	newBytes   []byte
	cfgPath    string
}

func newPreflightFixture(t *testing.T) preflightFixture {
	t.Helper()
	installDir := t.TempDir()
	downloadDir := t.TempDir()

	exeName := "compute-agent"
	newName := "compute-agent.new"
	if runtime.GOOS == "windows" {
		exeName += ".exe"
		newName += ".exe"
	}
	f := preflightFixture{
		exePath:    filepath.Join(installDir, exeName),
		exeBytes:   []byte("the running agent binary\n"),
		newBinPath: filepath.Join(downloadDir, newName),
		cfgPath:    filepath.Join(installDir, "agent-config.json"),
	}
	if err := os.WriteFile(f.exePath, f.exeBytes, 0o755); err != nil {
		t.Fatalf("write running executable: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test binary: %v", err)
	}
	if err := copyFileAtomic(self, f.newBinPath, 0o755); err != nil {
		t.Fatalf("copy test binary as the new release: %v", err)
	}
	if f.newBytes, err = os.ReadFile(f.newBinPath); err != nil {
		t.Fatalf("read new release: %v", err)
	}
	return f
}

func (f preflightFixture) env(mode string) []string {
	return append(os.Environ(), fakeReleaseEnv+"="+mode, fakeReleaseWantConfigEnv+"="+f.cfgPath)
}

// assertUntouched checks the running executable is byte-identical and is the
// only file left in the install dir (no staged copy).
func (f preflightFixture) assertUntouched(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(f.exePath)
	if err != nil {
		t.Fatalf("running executable is gone: %v", err)
	}
	if !bytes.Equal(got, f.exeBytes) {
		t.Fatalf("running executable was replaced (%d bytes, want the original %d)", len(got), len(f.exeBytes))
	}
	entries, err := os.ReadDir(filepath.Dir(f.exePath))
	if err != nil {
		t.Fatalf("read install dir: %v", err)
	}
	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("install dir holds %q, want only the running executable", names)
	}
}

func TestInstallVerified_RefusedConfigLeavesExecutable(t *testing.T) {
	f := newPreflightFixture(t)

	res := installVerified(context.Background(), f.newBinPath, f.exePath, f.cfgPath, f.env("refuse"), 30*time.Second)

	if res.OK {
		t.Fatalf("install went ahead although the new binary refused the config: %+v", res)
	}
	if res.Error != "preflight" {
		t.Fatalf("Error = %q, want preflight (detail %q)", res.Error, res.Detail)
	}
	if !strings.Contains(res.Detail, "failed to load config: clientId is required") {
		t.Fatalf("Detail does not carry the new binary's stderr: %q", res.Detail)
	}
	if !strings.Contains(res.Detail, f.cfgPath) {
		t.Fatalf("Detail does not name the config that was checked: %q", res.Detail)
	}
	f.assertUntouched(t)
}

func TestInstallVerified_AcceptedConfigSwaps(t *testing.T) {
	f := newPreflightFixture(t)

	res := installVerified(context.Background(), f.newBinPath, f.exePath, f.cfgPath, f.env("accept"), 30*time.Second)

	if !res.OK {
		t.Fatalf("install refused although the new binary accepted the config: %+v", res)
	}
	got, err := os.ReadFile(f.exePath)
	if err != nil {
		t.Fatalf("read installed executable: %v", err)
	}
	if !bytes.Equal(got, f.newBytes) {
		t.Fatalf("installed executable is not the new release (%d bytes, want %d)", len(got), len(f.newBytes))
	}
	staged := f.exePath + ".new"
	if runtime.GOOS == "windows" {
		staged += ".exe"
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staged copy %s left behind (stat err %v)", staged, err)
	}
}

func TestInstallVerified_TimeoutRefuses(t *testing.T) {
	f := newPreflightFixture(t)

	start := time.Now()
	res := installVerified(context.Background(), f.newBinPath, f.exePath, f.cfgPath, f.env("hang"), 500*time.Millisecond)

	if res.OK || res.Error != "preflight" {
		t.Fatalf("result = %+v, want a preflight refusal", res)
	}
	if !strings.Contains(res.Detail, "did not finish within 500ms") {
		t.Fatalf("Detail does not say the check timed out: %q", res.Detail)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("preflight took %v; the timeout did not bound it", took)
	}
	f.assertUntouched(t)
}

func TestInstallVerified_SpawnFailureRefuses(t *testing.T) {
	f := newPreflightFixture(t)
	if err := os.WriteFile(f.newBinPath, []byte("not an executable\n"), 0o644); err != nil {
		t.Fatalf("write unrunnable new binary: %v", err)
	}

	res := installVerified(context.Background(), f.newBinPath, f.exePath, f.cfgPath, f.env("accept"), 30*time.Second)

	if res.OK || res.Error != "preflight" {
		t.Fatalf("result = %+v, want a preflight refusal", res)
	}
	if !strings.Contains(res.Detail, "--check-config") {
		t.Fatalf("Detail does not say the check could not run: %q", res.Detail)
	}
	f.assertUntouched(t)
}

func TestInstallVerified_UnknownConfigPathRefuses(t *testing.T) {
	f := newPreflightFixture(t)

	res := installVerified(context.Background(), f.newBinPath, f.exePath, "", f.env("accept"), 30*time.Second)

	if res.OK || res.Error != "preflight" {
		t.Fatalf("result = %+v, want a preflight refusal", res)
	}
	if !strings.Contains(res.Detail, "does not know which config file") {
		t.Fatalf("Detail does not say the config path is unknown: %q", res.Detail)
	}
	f.assertUntouched(t)
}

func TestInstallVerified_StderrIsBounded(t *testing.T) {
	f := newPreflightFixture(t)

	res := installVerified(context.Background(), f.newBinPath, f.exePath, f.cfgPath, f.env("noisy"), 30*time.Second)

	if res.OK || res.Error != "preflight" {
		t.Fatalf("result = %+v, want a preflight refusal", res)
	}
	kept := strings.Repeat("x", preflightStderrLimit)
	if !strings.Contains(res.Detail, kept) || strings.Contains(res.Detail, kept+"x") {
		t.Fatalf("Detail does not keep exactly %d bytes of stderr (len %d)", preflightStderrLimit, len(res.Detail))
	}
	if !strings.Contains(res.Detail, fmt.Sprintf("[stderr cut at %d bytes]", preflightStderrLimit)) {
		t.Fatalf("Detail does not say stderr was cut: %q", res.Detail[len(res.Detail)-80:])
	}
	f.assertUntouched(t)
}

func TestNew_KeepsConfigPath(t *testing.T) {
	cfg := &config.Config{
		ClientID:  "test-client",
		ServerURL: "https://example.com",
		AuthToken: "test-token",
		Transport: config.TransportConfig{Path: "/ws/agent"},
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	path := filepath.Join(t.TempDir(), "agent-config.json")

	agent, err := New(cfg, path, log)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if agent.cfgPath != path {
		t.Fatalf("cfgPath = %q, want %q", agent.cfgPath, path)
	}
}
