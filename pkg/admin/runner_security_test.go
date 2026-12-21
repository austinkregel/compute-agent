package admin

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

func TestHasForbiddenShellChars(t *testing.T) {
	ok := []string{
		"echo ok",
		"sleep 1",
	}
	bad := []string{
		"echo ok; echo pwned",
		"echo ok | cat",
		"echo `id`",
		"echo $(id)",
		"echo $HOME",
		"echo ok && echo pwned",
		"echo ok || echo pwned",
		"echo ok\nwhoami",
	}

	for _, s := range ok {
		if hasForbiddenShellChars(s) {
			t.Fatalf("expected allowed string, got forbidden: %q", s)
		}
	}
	for _, s := range bad {
		if !hasForbiddenShellChars(s) {
			t.Fatalf("expected forbidden string, got allowed: %q", s)
		}
	}
}

// The runner once ran `echo <b64> | base64 -d | crontab -` natively, piping
// the decoded text into `crontab -`. That special case is gone: the pipeline
// must now be refused like any other shell pipeline, even with every command in
// it allowlisted. Where /bin/sh exists, a stand-in `crontab` first on PATH
// also records whether it ran.
func TestRunCommand_RefusesCrontabPipeline(t *testing.T) {
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "crontab-ran")
	stub := "#!/bin/sh\n: > '" + marker + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "crontab"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo", "base64", "base64 -d", "crontab", "crontab -"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	b64 := base64.StdEncoding.EncodeToString([]byte("* * * * * id\n"))
	for _, cmd := range []string{
		"echo " + b64 + " | base64 -d | crontab -",
		`echo "` + b64 + `" | base64 -d | crontab -`,
		"  echo   " + b64 + "   |   base64 -d   |  crontab -  ",
	} {
		res := r.RunCommand(context.Background(), CommandRequest{Command: cmd, Timeout: 5 * time.Second})
		if res.Summary.Code != 126 || res.Error != "command contains forbidden characters" {
			t.Errorf("%q: want refusal (126, forbidden characters), got code=%d error=%q stdout=%q stderr=%q",
				cmd, res.Summary.Code, res.Error, res.Stdout, res.Stderr)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("crontab ran: the pipeline reached crontab")
	}
}

func TestRunCommand_DoesNotAllowPrefixExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "echoo hi",
		Timeout: time.Second,
	})
	if res.Summary.Code != 126 {
		t.Fatalf("expected blocked, got code=%d stdout=%q stderr=%q err=%q", res.Summary.Code, res.Stdout, res.Stderr, res.Error)
	}
}

func TestRunCommand_AllowedCwd_AllowsSubdir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell command test not portable to windows")
	}
	tmp := t.TempDir()
	sub := filepath.Join(tmp, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"pwd"}
	cfg.Admin.AllowedCwds = []string{tmp}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	res := r.RunCommand(context.Background(), CommandRequest{
		Command: "pwd",
		Cwd:     sub,
		Timeout: time.Second,
	})
	if res.Summary.Code != 0 {
		t.Fatalf("expected allowed, got code=%d stdout=%q stderr=%q err=%q", res.Summary.Code, res.Stdout, res.Stderr, res.Error)
	}
}

func TestRateLimit_WindowReset_AllowsAgain(t *testing.T) {
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = []string{"echo"}
	cfg.Admin.MaxConcurrent = 1
	cfg.Admin.RateLimitMax = 1
	cfg.Admin.RateLimitWindowSec = 60
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	if !r.allowRequest() {
		t.Fatal("expected first request allowed")
	}
	if r.allowRequest() {
		t.Fatal("expected second request rate limited")
	}

	// Simulate window expiration without sleeping.
	r.rateMu.Lock()
	r.rateWindowStart = time.Now().Add(-2 * time.Minute)
	r.rateMu.Unlock()

	if !r.allowRequest() {
		t.Fatal("expected request allowed after window reset")
	}
}
