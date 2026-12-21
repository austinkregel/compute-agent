//go:build !windows

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
	"github.com/austinkregel/compute-agent/pkg/transport"
)

// This file runs POSIX touch(1), so it is built where that exists.

// The control plane sends admin_run with no token, only the command (see
// handleRestart/handleShutdown in server/internal/api/routes.go and adminCommand in
// server/internal/cli/cli.go); the session signature authenticates it. When
// admin.requireToken existed, setting it refused every one of these, which is
// the dashboard's restart and shut-down. The command, decoded from exactly
// that payload, now runs as the allowlist permits.
func TestAdminRun_RunsTheControlPlanesPayload(t *testing.T) {
	target := filepath.Join(t.TempDir(), "ran")

	cfg := testutil.Config(t)
	cfg.ClientID = "Robin"
	cfg.ServerURL = "https://example.com"
	cfg.AuthToken = "robin-test-token"
	cfg.Admin.Allowed = []string{"touch"}
	cfg.Admin.MaxConcurrent = 1
	log, _ := logging.New(logging.Options{Level: "error"})
	agent := mustNewAgent(t, cfg, log)

	payload, err := json.Marshal(map[string]any{"cmd": map[string]any{"command": "touch " + target}})
	if err != nil {
		t.Fatal(err)
	}
	var msg transport.AdminCommand
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatal(err)
	}
	agent.handleAdminRun(msg)

	if _, err := os.Stat(target); err != nil {
		t.Fatalf("admin_run as the control plane sends it did not run: %v", err)
	}
}
