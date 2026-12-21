package admin

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

func TestRunCommandAllowlist(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, err := logging.New(logging.Options{Level: "error"})
	if err != nil {
		t.Fatalf("log init: %v", err)
	}
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "echo hello",
		Timeout: time.Second,
	})
	if res.Summary.Code != 0 {
		t.Fatalf("expected success, got code=%d error=%s", res.Summary.Code, res.Error)
	}
	if res.Stdout == "" {
		t.Fatalf("expected stdout to contain data")
	}

	denied := r.RunCommand(context.Background(), CommandRequest{
		Command: "uptime",
		Timeout: time.Second,
	})
	if denied.Summary.Code != 126 {
		t.Fatalf("expected allowlist to block command, got %d", denied.Summary.Code)
	}
}

func TestRunCommand_CommandInjection_Blocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	// This used to be exploitable because allow-list prefix matching + `/bin/sh -c`
	// would happily execute both commands.
	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "echo ok; echo pwned",
		Timeout: time.Second,
	})
	if res.Summary.Code != 126 {
		t.Fatalf("expected injection attempt to be blocked, got code=%d stdout=%q stderr=%q err=%q",
			res.Summary.Code, res.Stdout, res.Stderr, res.Error)
	}
	if contains(res.Stdout, "pwned") {
		t.Fatalf("expected blocked command to not execute injected payload, stdout=%q", res.Stdout)
	}
}

func TestRunCommand_ShellInjection_Blocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	tests := []string{
		`echo $(id)`,
		"echo `id`",
		`echo $HOME`,
	}
	for _, tc := range tests {
		t.Run(tc, func(t *testing.T) {
			res := r.RunCommand(context.Background(), CommandRequest{
				Command: tc,
				Timeout: time.Second,
			})
			if res.Summary.Code != 126 {
				t.Fatalf("expected shell injection attempt to be blocked, got code=%d stdout=%q stderr=%q err=%q",
					res.Summary.Code, res.Stdout, res.Stderr, res.Error)
			}
		})
	}
}

func TestRunCommand_PathTraversal_Cwd_Blocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"pwd"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	tests := []string{
		"/etc",
		"../../../etc",
	}
	for _, cwd := range tests {
		t.Run(cwd, func(t *testing.T) {
			res := r.RunCommand(context.Background(), CommandRequest{
				Command: "pwd",
				Cwd:     cwd,
				Timeout: time.Second,
			})
			if res.Summary.Code != 126 {
				t.Fatalf("expected disallowed cwd to be blocked, got code=%d stdout=%q stderr=%q err=%q",
					res.Summary.Code, res.Stdout, res.Stderr, res.Error)
			}
		})
	}
}

func TestRunCommand_EnvironmentSanitization(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	t.Setenv("SECRET", "shh")
	t.Setenv("API_KEY", "k")

	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"env"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "env",
		Timeout: time.Second,
	})
	if res.Summary.Code != 0 {
		t.Fatalf("expected env to run, got code=%d err=%q stderr=%q", res.Summary.Code, res.Error, res.Stderr)
	}
	if contains(res.Stdout, "SECRET=") || contains(res.Stdout, "API_KEY=") {
		t.Fatalf("expected sensitive env vars to be stripped, got stdout=%q", res.Stdout)
	}
}

func TestAdminRun_RateLimit_Enforced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	cfg.Admin.RateLimitMax = 2
	cfg.Admin.RateLimitWindowSec = 60
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	for i := 0; i < 2; i++ {
		res := r.RunCommand(context.Background(), CommandRequest{
			Command: "echo ok",
			Timeout: time.Second,
		})
		if res.Summary.Code != 0 {
			t.Fatalf("expected request %d to be allowed, got code=%d err=%q", i+1, res.Summary.Code, res.Error)
		}
	}

	limited := r.RunCommand(context.Background(), CommandRequest{
		Command: "echo blocked",
		Timeout: time.Second,
	})
	if limited.Summary.Code != 429 {
		t.Fatalf("expected rate limit to be enforced (code 429), got code=%d stdout=%q stderr=%q err=%q",
			limited.Summary.Code, limited.Stdout, limited.Stderr, limited.Error)
	}
}

func TestRunCommand_Success(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "echo test-output",
		Timeout: time.Second,
	})

	if res.Summary.Code != 0 {
		t.Errorf("expected exit code 0, got %d", res.Summary.Code)
	}
	if !contains(res.Stdout, "test-output") {
		t.Errorf("expected stdout to contain 'test-output', got %q", res.Stdout)
	}
	// Duration might be 0 for very fast commands, but should be set (>= 0)
	if res.Summary.DurationMs < 0 {
		t.Error("expected duration to be non-negative")
	}
}

func TestRunCommand_Timeout(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timeout test in short mode")
	}
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"sleep"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "sleep 5",
		Timeout: 100 * time.Millisecond,
	})

	if res.Summary.Code != 124 {
		t.Errorf("expected timeout exit code 124, got %d", res.Summary.Code)
	}
}

func TestRunCommand_ExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"sh"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "sh -c 'exit 42'",
		Timeout: time.Second,
	})

	if res.Summary.Code != 42 {
		t.Errorf("expected exit code 42, got %d", res.Summary.Code)
	}
}

func TestRunCommand_Stderr(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"sh"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "sh -c 'echo error >&2'",
		Timeout: time.Second,
	})

	if !contains(res.Stderr, "error") {
		t.Errorf("expected stderr to contain 'error', got %q", res.Stderr)
	}
}

func TestRunCommand_WorkingDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	tmpdir := t.TempDir()
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"pwd"}
	cfg.Admin.AllowedCwds = []string{tmpdir}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "pwd",
		Cwd:     tmpdir,
		Timeout: time.Second,
	})

	if !contains(res.Stdout, tmpdir) {
		t.Errorf("expected pwd to show %q, got %q", tmpdir, res.Stdout)
	}
}

func TestRunCommand_EmptyCommand(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "",
		Timeout: time.Second,
	})

	if res.Summary.Code != 1 {
		t.Errorf("expected exit code 1 for empty command, got %d", res.Summary.Code)
	}
	if res.Error == "" {
		t.Error("expected error message for empty command")
	}
}

// An empty allowlist permits nothing. An agent configured with no
// admin.allowed, or one whose entries all failed to tokenize, lands here.
func TestRunCommand_Allowlist_EmptyDeniesAll(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	for _, cmd := range []string{"echo test", "cat /etc/shadow", "curl https://example.com"} {
		res := r.RunCommand(context.Background(), CommandRequest{Command: cmd, Timeout: time.Second})
		if res.Summary.Code != 126 {
			t.Errorf("%q: code %d, want 126 (blocked) with an empty allowlist", cmd, res.Summary.Code)
		}
	}
}

// An entry that cannot be read as a command was dropped with a warning,
// leaving the host permitting fewer commands than its config lists. Now the
// runner is refused, naming the entry, and so is the config by CheckConfig.
func TestNewRunner_RefusesAnUnreadableAllowlistEntry(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	for _, tc := range []struct {
		allowed []string
		want    string
	}{
		{[]string{"echo ok", `echo "unterminated`}, `admin.allowedCommands[1] "echo \"unterminated" cannot be read as a command: unclosed quote`},
		{[]string{`echo a\`}, "admin.allowedCommands[0]"},
		{[]string{"uptime", "", `""`}, `admin.allowedCommands[2] "\"\"" names no command`},
	} {
		cfg := testutil.Config(t)
		cfg.Admin.Allowed = tc.allowed
		r, err := NewRunner(cfg, log, ShellCallbacks{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("NewRunner(allowed %q) error = %v, want one containing %q", tc.allowed, err, tc.want)
		}
		if r != nil {
			t.Fatal("NewRunner returned a runner along with the error")
		}
		if err := CheckConfig(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("CheckConfig(allowed %q) error = %v, want one containing %q", tc.allowed, err, tc.want)
		}
	}
}

// A blank entry names no command, so it is passed over; a list of only blank
// entries permits nothing, the same as an empty one.
func TestRunCommand_BlankAllowlistEntriesDenyAll(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"   ", ""}
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{Command: "echo test", Timeout: time.Second})
	if res.Summary.Code != 126 {
		t.Errorf("code %d, want 126 when the allowlist holds only blank entries", res.Summary.Code)
	}
}

// Each of these was replaced by a default where the runner read it
// (admin.maxConcurrent by 1, admin.rateLimitWindowSec by 60s) or could not be
// used as written. Now the runner is refused, naming the key.
func TestNewRunner_RefusesUnusableSettings(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"zero max concurrent", func(c *config.Config) { c.Admin.MaxConcurrent = 0 }, "admin.maxConcurrent must be greater than 0, got 0"},
		{"negative max concurrent", func(c *config.Config) { c.Admin.MaxConcurrent = -2 }, "admin.maxConcurrent must be greater than 0, got -2"},
		{"zero default timeout", func(c *config.Config) { c.Admin.DefaultTimeoutSec = 0 }, "admin.defaultTimeoutSec must be greater than 0, got 0"},
		{"negative rate limit", func(c *config.Config) { c.Admin.RateLimitMax = -1 }, "admin.rateLimitMax must not be negative"},
		{"rate limit without a window", func(c *config.Config) { c.Admin.RateLimitMax, c.Admin.RateLimitWindowSec = 5, 0 }, "admin.rateLimitWindowSec must be greater than 0 while admin.rateLimitMax is set, got 0"},
		{"negative idle timeout", func(c *config.Config) { c.Shell.IdleTimeoutSec = -1 }, "shell.idleTimeoutSec must not be negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testutil.Config(t)
			tc.mutate(cfg)
			r, err := NewRunner(cfg, log, ShellCallbacks{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewRunner error = %v, want one containing %q", err, tc.want)
			}
			if r != nil {
				t.Fatal("NewRunner returned a runner along with the error")
			}
		})
	}
	t.Run("nil config", func(t *testing.T) {
		if _, err := NewRunner(nil, log, ShellCallbacks{}); err == nil || !strings.Contains(err.Error(), "config is required") {
			t.Fatalf("NewRunner(nil) error = %v, want config is required", err)
		}
	})
	// Without a limit, the window is not read.
	t.Run("no limit, no window", func(t *testing.T) {
		cfg := testutil.Config(t)
		cfg.Admin.RateLimitMax, cfg.Admin.RateLimitWindowSec = 0, 0
		mustRunner(t, cfg, log, ShellCallbacks{})
	})
}

func mustRunner(t *testing.T, cfg *config.Config, log *logging.Logger, callbacks ShellCallbacks) *Runner {
	t.Helper()
	r, err := NewRunner(cfg, log, callbacks)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return r
}

func TestRunCommand_Allowlist_CaseInsensitive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"ECHO"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "echo test",
		Timeout: time.Second,
	})

	if res.Summary.Code != 0 {
		t.Errorf("expected case-insensitive match, got code %d", res.Summary.Code)
	}
}

func TestRunCommand_Allowlist_PrefixMatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "echo hello world",
		Timeout: time.Second,
	})

	if res.Summary.Code != 0 {
		t.Errorf("expected prefix match to work, got code %d", res.Summary.Code)
	}
}

func TestRunCommand_MaxConcurrent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"sleep"}
	cfg.Admin.MaxConcurrent = 2
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	// Start two commands that should both run
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done1 := make(chan CommandResult, 1)
	done2 := make(chan CommandResult, 1)
	done3 := make(chan CommandResult, 1)

	go func() {
		done1 <- r.RunCommand(ctx, CommandRequest{
			Command: "sleep 0.5",
			Timeout: time.Second,
		})
	}()
	go func() {
		done2 <- r.RunCommand(ctx, CommandRequest{
			Command: "sleep 0.5",
			Timeout: time.Second,
		})
	}()
	go func() {
		done3 <- r.RunCommand(ctx, CommandRequest{
			Command: "sleep 0.5",
			Timeout: time.Second,
		})
	}()

	// All three should complete (third waits for slot)
	<-done1
	<-done2
	<-done3
}

func TestStartShell_Disabled(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = false
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	err := r.StartShell(context.Background(), "session-1")
	if err != ErrShellDisabled {
		t.Errorf("expected ErrShellDisabled, got %v", err)
	}
}

func TestStartShell_EmptySessionID(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	cfg.Shell.Command = "/bin/bash"
	cfg.Shell.Args = []string{"-l"}
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	err := r.StartShell(context.Background(), "")
	if err == nil {
		t.Error("expected error for empty session ID")
	}
}

func TestShell_SendInput_UnknownSession(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	err := r.SendInput("unknown-session", "test")
	if err == nil {
		t.Error("expected error for unknown session")
	}
}

func TestShell_Resize_UnknownSession(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	err := r.Resize("unknown-session", 80, 24)
	if err == nil {
		t.Error("expected error for unknown session")
	}
}

func TestShell_Resize_InvalidDimensions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PTY test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	cfg.Shell.Command = "/bin/bash"
	cfg.Shell.Args = []string{"-l"}
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	err := r.StartShell(context.Background(), "session-1")
	if err != nil {
		t.Fatalf("StartShell: %v", err)
	}
	defer r.CloseShell("session-1")

	// Invalid dimensions should be ignored (not error)
	err = r.Resize("session-1", 0, 24)
	if err != nil {
		t.Errorf("expected invalid dimensions to be ignored, got error: %v", err)
	}

	err = r.Resize("session-1", 80, 0)
	if err != nil {
		t.Errorf("expected invalid dimensions to be ignored, got error: %v", err)
	}
}

func TestShell_Close_UnknownSession(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	// Closing unknown session should not error
	err := r.CloseShell("unknown-session")
	if err != nil {
		t.Errorf("expected no error for unknown session, got %v", err)
	}
}

func TestShell_OutputCallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PTY test not portable to windows")
	}
	outputs := make([][]byte, 0)
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	cfg.Shell.Command = "/bin/bash"
	cfg.Shell.Args = []string{"-l"}
	callbacks := ShellCallbacks{
		OnOutput: func(session string, data []byte) {
			outputs = append(outputs, data)
		},
	}
	r := mustRunner(t, cfg, log, callbacks)

	err := r.StartShell(context.Background(), "session-1")
	if err != nil {
		t.Fatalf("StartShell: %v", err)
	}
	defer r.CloseShell("session-1")

	// Send input that should produce output
	time.Sleep(100 * time.Millisecond) // Give shell time to start
	err = r.SendInput("session-1", "echo test-output\n")
	if err != nil {
		t.Fatalf("SendInput: %v", err)
	}

	// Wait a bit for output
	time.Sleep(200 * time.Millisecond)

	// Check if we got any output
	if len(outputs) == 0 {
		t.Error("expected output callback to be called")
	}
}

func TestShell_ClosedCallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PTY test not portable to windows")
	}
	var closedSession string
	var closedCode int
	var closedReason string

	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	cfg.Shell.Command = "/bin/bash"
	cfg.Shell.Args = []string{"-l", "-c", "exit 42"}
	callbacks := ShellCallbacks{
		OnClosed: func(session string, code int, reason string) {
			closedSession = session
			closedCode = code
			closedReason = reason
		},
	}
	r := mustRunner(t, cfg, log, callbacks)

	err := r.StartShell(context.Background(), "session-1")
	if err != nil {
		t.Fatalf("StartShell: %v", err)
	}

	// Wait for shell to exit
	time.Sleep(500 * time.Millisecond)

	if closedSession != "session-1" {
		t.Errorf("expected closed callback with session 'session-1', got %q", closedSession)
	}
	if closedCode != 42 {
		t.Errorf("expected closed callback with code 42, got %d", closedCode)
	}
	if closedReason == "" {
		t.Error("expected closed callback with reason")
	}
}

func TestShell_IdleTimeout_AutoClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PTY test not portable to windows")
	}

	closed := make(chan struct{})
	var closedReason string

	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.EnableShell = true
	cfg.Admin.MaxConcurrent = 1
	cfg.Shell.Command = "/bin/sleep"
	cfg.Shell.Args = []string{"1000"}
	cfg.Shell.IdleTimeoutSec = 1
	callbacks := ShellCallbacks{
		OnClosed: func(session string, code int, reason string) {
			closedReason = reason
			select {
			case <-closed:
			default:
				close(closed)
			}
		},
	}
	r := mustRunner(t, cfg, log, callbacks)

	if err := r.StartShell(context.Background(), "session-1"); err != nil {
		t.Fatalf("StartShell: %v", err)
	}

	select {
	case <-closed:
		// ok
	case <-time.After(3 * time.Second):
		t.Fatalf("expected shell to close due to idle timeout")
	}
	if closedReason != "idle timeout" {
		t.Fatalf("expected close reason %q, got %q", "idle timeout", closedReason)
	}
}

func TestRunCommand_DefaultTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timeout test in short mode")
	}
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"sleep"}
	cfg.Admin.MaxConcurrent = 1
	cfg.Admin.DefaultTimeoutSec = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	// Command with no timeout should use default
	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "sleep 2",
		Timeout: 0, // Use default
	})

	if res.Summary.Code != 124 {
		t.Errorf("expected timeout exit code 124, got %d", res.Summary.Code)
	}
}

func contains(s, substr string) bool {
	return strings.Contains(s, substr)
}

func TestExec_AllowlistAndCwd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	cfg.Admin.DefaultTimeoutSec = 5
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	// Allowlisted command runs.
	ok := r.Exec(context.Background(), "echo hi", "", time.Second)
	if ok.Summary.Code != 0 || strings.TrimSpace(ok.Stdout) != "hi" {
		t.Fatalf("echo: code=%d stdout=%q err=%s", ok.Summary.Code, ok.Stdout, ok.Error)
	}

	// Non-allowlisted command blocked.
	blocked := r.Exec(context.Background(), "uptime", "", time.Second)
	if blocked.Summary.Code != 126 {
		t.Fatalf("expected blocked (126), got %d", blocked.Summary.Code)
	}

	// Runs in the requested cwd. (Resolve symlinks: macOS /var → /private/var.)
	dir := t.TempDir()
	resolved, _ := filepath.EvalSymlinks(dir)
	if err := r.SetAllowlist([]string{"pwd"}); err != nil {
		t.Fatal(err)
	}
	pwd := r.Exec(context.Background(), "pwd", dir, time.Second)
	if got := strings.TrimSpace(pwd.Stdout); pwd.Summary.Code != 0 || (got != dir && got != resolved) {
		t.Fatalf("pwd in cwd: code=%d stdout=%q want %q", pwd.Summary.Code, got, dir)
	}
}

func TestSetAllowlist_UpdatesPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	cfg.Admin.DefaultTimeoutSec = 5
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	// Initially only echo is allowed.
	if r.Exec(context.Background(), "true", "", time.Second).Summary.Code != 126 {
		t.Fatal("expected 'true' blocked before allowlist update")
	}
	// Push a new allowlist; now 'true' is allowed and 'echo' is not.
	if err := r.SetAllowlist([]string{"true"}); err != nil {
		t.Fatal(err)
	}
	if code := r.Exec(context.Background(), "true", "", time.Second).Summary.Code; code != 0 {
		t.Fatalf("expected 'true' allowed after update, got %d", code)
	}
	if code := r.Exec(context.Background(), "echo x", "", time.Second).Summary.Code; code != 126 {
		t.Fatalf("expected 'echo' blocked after update, got %d", code)
	}
	// A control plane pushing an empty list permits nothing.
	if err := r.SetAllowlist(nil); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"echo x", "true"} {
		if code := r.Exec(context.Background(), cmd, "", time.Second).Summary.Code; code != 126 {
			t.Fatalf("%q: code %d, want 126 after an empty allowlist push", cmd, code)
		}
	}
}

// An entry of a pushed allowlist that cannot be read as a command was dropped,
// and the rest applied. Now the whole push is rejected with an error naming
// the entry's index and why, and the allowlist in force stays as it was.
func TestSetAllowlist_RejectsAPushWithAnUnreadableEntry(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	r := mustRunner(t, cfg, log, ShellCallbacks{})
	if err := r.SetAllowlist([]string{"true"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		push   []string
		index  int
		entry  string
		reason string
	}{
		{[]string{"uptime", "", `echo "x`}, 2, `echo "x`, "cannot be read as a command: unclosed quote"},
		{[]string{`uptime\`}, 0, `uptime\`, "cannot be read as a command: dangling escape"},
		{[]string{"uptime", `  ""  `}, 1, `""`, "names no command"},
	} {
		err := r.SetAllowlist(tc.push)
		var entryErr *AllowlistEntryError
		if !errors.As(err, &entryErr) {
			t.Fatalf("SetAllowlist(%q) error = %v, want an *AllowlistEntryError", tc.push, err)
		}
		if entryErr.Index != tc.index || entryErr.Entry != tc.entry || entryErr.Reason != tc.reason {
			t.Errorf("SetAllowlist(%q) error = %+v, want index %d, entry %q, reason %q", tc.push, *entryErr, tc.index, tc.entry, tc.reason)
		}
		if want := fmt.Sprintf("allowlist entry %d %q %s", tc.index, tc.entry, tc.reason); err.Error() != want {
			t.Errorf("error text = %q, want %q", err.Error(), want)
		}
		// Judged by the allowlist's verdict, not by running the command.
		if !allowlistBlocks(r, "uptime") || allowlistBlocks(r, "true") {
			t.Fatalf("after the rejected push %q the allowlist in force changed", tc.push)
		}
	}
}

// Blank entries in a push are passed over, as in the config file.
func TestSetAllowlist_PassesOverBlankEntries(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	r := mustRunner(t, testutil.Config(t), log, ShellCallbacks{})
	if err := r.SetAllowlist([]string{"", "  ", "true"}); err != nil {
		t.Fatalf("SetAllowlist with blank entries: %v", err)
	}
	if allowlistBlocks(r, "true") || !allowlistBlocks(r, "uptime") {
		t.Fatal("the push's one command is not what the allowlist permits")
	}
}

// allowlistBlocks reports whether r's allowlist refuses command.
func allowlistBlocks(r *Runner, command string) bool {
	res := r.Exec(context.Background(), command, "", time.Second)
	return strings.Contains(res.Stderr, "command blocked by allowlist")
}
