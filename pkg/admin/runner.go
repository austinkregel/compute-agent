package admin

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"aead.dev/minisign"
	"github.com/creack/pty"

	"github.com/austinkregel/compute-agent/pkg/cmdline"
	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
)

// ErrShellDisabled is returned when shell access is disabled in config.
var ErrShellDisabled = errors.New("shell access disabled")

// Runner executes ad-hoc commands (`admin_run`) and interactive shells.
type Runner struct {
	cfg       *config.Config
	log       *logging.Logger
	callbacks ShellCallbacks

	slots chan struct{}

	sessionsMu sync.RWMutex
	sessions   map[string]*shellSession

	allowedMu sync.RWMutex
	allowed   [][]string

	// Signature-based trust: a signed first-party binary runs even when the
	// command allowlist wouldn't permit it (see isSignedTrusted).
	trustedKeys     []minisign.PublicKey
	signatureStrict bool
	sigCacheMu      sync.Mutex
	sigCache        map[string]sigCacheEntry

	rateMu          sync.Mutex
	rateWindowStart time.Time
	rateCount       int
}

// ShellCallbacks capture PTY output + lifecycle hooks.
type ShellCallbacks struct {
	OnOutput func(session string, data []byte)
	OnClosed func(session string, exitCode int, reason string)
}

// CommandRequest represents a server-issued admin command.
type CommandRequest struct {
	Token   string
	Command string
	Timeout time.Duration
	Cwd     string
}

// CommandResult mirrors the payload expected by the control plane.
type CommandResult struct {
	Stdout  string         `json:"stdout"`
	Stderr  string         `json:"stderr"`
	Summary CommandSummary `json:"summary"`
	Error   string         `json:"error,omitempty"`
}

// CommandSummary captures exit metadata.
type CommandSummary struct {
	Code       int   `json:"code"`
	DurationMs int64 `json:"durationMs"`
}

type shellSession struct {
	id      string
	cmd     *exec.Cmd
	ctx     context.Context
	cancel  context.CancelFunc
	stdin   io.Writer
	resize  func(int, int) error
	closer  io.Closer
	done    chan struct{}
	started time.Time

	idleTimeout time.Duration
	activityCh  chan struct{}

	closeReasonMu sync.Mutex
	closeReason   string
}

// CheckConfig refuses an admin config the runner cannot use as written: a
// value it would otherwise replace by a default, or an allowlist entry or
// trusted signer it would otherwise drop, so that the host would permit or
// trust less than its config lists. Errors name the config key.
func CheckConfig(cfg *config.Config) error {
	_, _, err := readConfig(cfg, nil)
	return err
}

// readConfig checks cfg and reads the allowlist and trusted signers from it.
// log, when not nil, is told about listed signers that are revoked.
func readConfig(cfg *config.Config, log *logging.Logger) ([][]string, []minisign.PublicKey, error) {
	if cfg == nil {
		return nil, nil, errors.New("admin: config is required")
	}
	a := cfg.Admin
	if a.MaxConcurrent <= 0 {
		return nil, nil, fmt.Errorf("admin.maxConcurrent must be greater than 0, got %d", a.MaxConcurrent)
	}
	if a.DefaultTimeoutSec <= 0 {
		return nil, nil, fmt.Errorf("admin.defaultTimeoutSec must be greater than 0, got %d", a.DefaultTimeoutSec)
	}
	if a.RateLimitMax < 0 {
		return nil, nil, fmt.Errorf("admin.rateLimitMax must not be negative (0 turns rate limiting off), got %d", a.RateLimitMax)
	}
	if a.RateLimitMax > 0 && a.RateLimitWindowSec <= 0 {
		return nil, nil, fmt.Errorf("admin.rateLimitWindowSec must be greater than 0 while admin.rateLimitMax is set, got %d", a.RateLimitWindowSec)
	}
	if cfg.Shell.IdleTimeoutSec < 0 {
		return nil, nil, fmt.Errorf("shell.idleTimeoutSec must not be negative (0 keeps idle shells open), got %d", cfg.Shell.IdleTimeoutSec)
	}

	allowed, err := parseAllowlist(a.Allowed)
	if err != nil {
		var entryErr *AllowlistEntryError
		if !errors.As(err, &entryErr) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("admin.allowedCommands[%d] %q %s", entryErr.Index, entryErr.Entry, entryErr.Reason)
	}

	keys, err := parseTrustedSigners(a.TrustedSigners, log)
	if err != nil {
		return nil, nil, err
	}
	return allowed, keys, nil
}

// AllowlistEntryError is an allowlist entry that cannot be read as a command.
type AllowlistEntryError struct {
	// Index is the entry's position in the list given.
	Index int
	// Entry is the entry, surrounding space trimmed.
	Entry string
	// Reason says why it cannot be read.
	Reason string
}

func (e *AllowlistEntryError) Error() string {
	return fmt.Sprintf("allowlist entry %d %q %s", e.Index, e.Entry, e.Reason)
}

// parseAllowlist reads allowlist entries as argv, surrounding space trimmed.
// A blank entry names no command, so it neither widens nor narrows the list
// and is passed over. Any other entry that cannot be read as a command is an
// *AllowlistEntryError: dropping it would leave the host permitting less than
// the list says.
func parseAllowlist(entries []string) ([][]string, error) {
	var allowed [][]string
	for i, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		toks, err := cmdline.Split(entry)
		if err != nil {
			return nil, &AllowlistEntryError{Index: i, Entry: entry, Reason: "cannot be read as a command: " + err.Error()}
		}
		if len(toks) == 0 {
			return nil, &AllowlistEntryError{Index: i, Entry: entry, Reason: "names no command"}
		}
		allowed = append(allowed, toks)
	}
	return allowed, nil
}

// NewRunner constructs an admin runner. It refuses a config CheckConfig
// refuses.
func NewRunner(cfg *config.Config, log *logging.Logger, callbacks ShellCallbacks) (*Runner, error) {
	if callbacks.OnOutput == nil {
		callbacks.OnOutput = func(string, []byte) {}
	}
	if callbacks.OnClosed == nil {
		callbacks.OnClosed = func(string, int, string) {}
	}

	allowed, keys, err := readConfig(cfg, log)
	if err != nil {
		return nil, err
	}

	return &Runner{
		cfg:             cfg,
		log:             log,
		callbacks:       callbacks,
		slots:           make(chan struct{}, cfg.Admin.MaxConcurrent),
		sessions:        make(map[string]*shellSession),
		allowed:         allowed,
		trustedKeys:     keys,
		signatureStrict: cfg.Admin.SignatureTrustStrict,
		sigCache:        make(map[string]sigCacheEntry),
	}, nil
}

// RunCommand executes a non-interactive command and returns stdout/stderr plus exit metadata.
func (r *Runner) RunCommand(ctx context.Context, req CommandRequest) CommandResult {
	if strings.TrimSpace(req.Command) == "" {
		return CommandResult{Error: "empty command", Summary: CommandSummary{Code: 1}}
	}

	if !r.allowRequest() {
		return CommandResult{
			Error:  "rate limited",
			Stderr: "rate limited",
			Summary: CommandSummary{
				Code: 429,
			},
		}
	}

	if hasForbiddenShellChars(req.Command) {
		return CommandResult{
			Error:  "command contains forbidden characters",
			Stderr: "command blocked: forbidden characters",
			Summary: CommandSummary{
				Code: 126,
			},
		}
	}

	cmdTokens, err := cmdline.Split(req.Command)
	if err != nil || len(cmdTokens) == 0 {
		return CommandResult{
			Error:  fmt.Sprintf("invalid command: %v", err),
			Stderr: "command blocked: invalid command",
			Summary: CommandSummary{
				Code: 126,
			},
		}
	}

	if !r.permitted(cmdTokens) {
		return CommandResult{
			Error:  fmt.Sprintf("command not allowed: %s", req.Command),
			Stderr: fmt.Sprintf("command blocked by allowlist: %s", req.Command),
			Summary: CommandSummary{
				Code: 126,
			},
		}
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = time.Duration(r.cfg.Admin.DefaultTimeoutSec) * time.Second
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := r.acquire(ctx); err != nil {
		return CommandResult{Error: err.Error(), Summary: CommandSummary{Code: 1}}
	}
	defer r.release()

	cmd := exec.CommandContext(ctx, cmdTokens[0], cmdTokens[1:]...)
	cmd.Env = sanitizedEnv()
	if strings.TrimSpace(req.Cwd) != "" {
		abs, err := filepath.Abs(req.Cwd)
		if err != nil {
			return CommandResult{
				Error:  fmt.Sprintf("invalid cwd: %v", err),
				Stderr: "command blocked: invalid cwd",
				Summary: CommandSummary{
					Code: 126,
				},
			}
		}
		abs = filepath.Clean(abs)
		if !r.isAllowedCwd(abs) {
			return CommandResult{
				Error:  "cwd not allowed",
				Stderr: "command blocked: cwd not allowed",
				Summary: CommandSummary{
					Code: 126,
				},
			}
		}
		cmd.Dir = abs
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start)

	code := 0
	if runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = 124
		} else if exitErr, ok := runErr.(*exec.ExitError); ok {
			code = exitStatus(exitErr)
		} else if errors.Is(runErr, context.DeadlineExceeded) {
			code = 124
		} else {
			code = 1
		}
	}

	res := CommandResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
		Summary: CommandSummary{
			Code:       code,
			DurationMs: duration.Milliseconds(),
		},
	}
	if runErr != nil {
		res.Error = runErr.Error()
	}
	return res
}

// SetAllowlist replaces the command allowlist at runtime (the control plane
// pushes the canonical list to agents). An empty list means "permit nothing"
// (matches isAllowed). A blank entry is passed over. Any other entry that
// cannot be read as a command rejects the whole list with an
// *AllowlistEntryError naming its index and why, and the allowlist in force
// stays exactly as it was. Thread-safe; governs both admin_run and Exec.
func (r *Runner) SetAllowlist(entries []string) error {
	next, err := parseAllowlist(entries)
	if err != nil {
		return err
	}
	r.allowedMu.Lock()
	r.allowed = next
	r.allowedMu.Unlock()
	return nil
}

// Exec runs a generic IDE command: same guards as RunCommand (forbidden chars,
// tokenize, allowlist, rate limit, timeout, output capture) but the caller is
// responsible for validating/confining cwd (the IDE confines to its browse
// roots, not the operator AllowedCwds policy).
func (r *Runner) Exec(ctx context.Context, command, cwd string, timeout time.Duration) CommandResult {
	if strings.TrimSpace(command) == "" {
		return CommandResult{Error: "empty command", Summary: CommandSummary{Code: 1}}
	}
	if !r.allowRequest() {
		return CommandResult{Error: "rate limited", Stderr: "rate limited", Summary: CommandSummary{Code: 429}}
	}
	if hasForbiddenShellChars(command) {
		return CommandResult{Error: "command contains forbidden characters", Stderr: "command blocked: forbidden characters", Summary: CommandSummary{Code: 126}}
	}
	tokens, err := cmdline.Split(command)
	if err != nil || len(tokens) == 0 {
		return CommandResult{Error: fmt.Sprintf("invalid command: %v", err), Stderr: "command blocked: invalid command", Summary: CommandSummary{Code: 126}}
	}
	if !r.permitted(tokens) {
		return CommandResult{Error: fmt.Sprintf("command not allowed: %s", command), Stderr: fmt.Sprintf("command blocked by allowlist: %s", command), Summary: CommandSummary{Code: 126}}
	}

	if timeout <= 0 {
		timeout = time.Duration(r.cfg.Admin.DefaultTimeoutSec) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := r.acquire(ctx); err != nil {
		return CommandResult{Error: err.Error(), Summary: CommandSummary{Code: 1}}
	}
	defer r.release()

	cmd := exec.CommandContext(ctx, tokens[0], tokens[1:]...)
	cmd.Env = sanitizedEnv()
	if strings.TrimSpace(cwd) != "" {
		cmd.Dir = cwd
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start)

	code := 0
	if runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = 124
		} else if exitErr, ok := runErr.(*exec.ExitError); ok {
			code = exitStatus(exitErr)
		} else {
			code = 1
		}
	}
	res := CommandResult{
		Stdout:  stdout.String(),
		Stderr:  stderr.String(),
		Summary: CommandSummary{Code: code, DurationMs: duration.Milliseconds()},
	}
	if runErr != nil {
		res.Error = runErr.Error()
	}
	return res
}

// StartShell launches an interactive shell session.
func (r *Runner) StartShell(ctx context.Context, sessionID string) error {
	if !r.cfg.Admin.EnableShell {
		return ErrShellDisabled
	}
	if !r.allowRequest() {
		return errors.New("rate limited")
	}
	if sessionID == "" {
		return errors.New("session id required")
	}
	if err := r.acquire(ctx); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, r.cfg.Shell.Command, r.cfg.Shell.Args...)
	cmd.Env = sanitizedEnv()

	sess := &shellSession{
		id:         sessionID,
		cmd:        cmd,
		ctx:        ctx,
		cancel:     cancel,
		done:       make(chan struct{}),
		started:    time.Now(),
		activityCh: make(chan struct{}, 1),
	}
	if r.cfg.Shell.IdleTimeoutSec > 0 {
		sess.idleTimeout = time.Duration(r.cfg.Shell.IdleTimeoutSec) * time.Second
	}

	var (
		stdio io.ReadWriteCloser
		err   error
	)
	if runtime.GOOS == "windows" {
		// Fallback to pipes; still functional for most shells.
		stdin, serr := cmd.StdinPipe()
		if serr != nil {
			r.release()
			return serr
		}
		stdout, serr := cmd.StdoutPipe()
		if serr != nil {
			r.release()
			return serr
		}
		cmd.Stderr = cmd.Stdout
		if err = cmd.Start(); err != nil {
			r.release()
			return err
		}
		sess.stdin = stdin
		sess.resize = func(int, int) error { return nil }
		go r.pipeOutput(sessionID, stdout, sess)
	} else {
		stdio, err = pty.Start(cmd)
		if err != nil {
			r.release()
			return err
		}
		ptmx, ok := stdio.(*os.File)
		if !ok {
			r.release()
			return errors.New("unexpected pty type")
		}
		sess.stdin = ptmx
		sess.closer = ptmx
		sess.resize = func(cols, rows int) error {
			if cols <= 0 || rows <= 0 {
				return nil
			}
			return pty.Setsize(ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
		}
		go r.pipeOutput(sessionID, ptmx, sess)
	}

	r.sessionsMu.Lock()
	r.sessions[sessionID] = sess
	r.sessionsMu.Unlock()

	go r.waitForShell(sessionID, sess)
	if sess.idleTimeout > 0 {
		go r.idleWatch(sessionID, sess)
	}
	return nil
}

// SendInput writes bytes to the PTY stdin.
func (r *Runner) SendInput(sessionID, data string) error {
	sess := r.getSession(sessionID)
	if sess == nil {
		return errors.New("unknown session")
	}
	if _, err := io.WriteString(sess.stdin, data); err != nil {
		return err
	}
	sess.signalActivity()
	return nil
}

// Resize adjusts the PTY window (best effort).
func (r *Runner) Resize(sessionID string, cols, rows int) error {
	sess := r.getSession(sessionID)
	if sess == nil {
		return errors.New("unknown session")
	}
	if sess.resize != nil {
		err := sess.resize(cols, rows)
		sess.signalActivity()
		return err
	}
	return nil
}

// CloseShell terminates the PTY session.
func (r *Runner) CloseShell(sessionID string) error {
	return r.CloseShellWithReason(sessionID, "closed")
}

// CloseShellWithReason terminates the PTY session and sets the close reason that will be
// surfaced in the OnClosed callback.
func (r *Runner) CloseShellWithReason(sessionID string, reason string) error {
	sess := r.removeSession(sessionID)
	if sess == nil {
		return nil
	}
	defer r.release()
	sess.setCloseReason(reason)
	sess.cancel()
	if sess.closer != nil {
		_ = sess.closer.Close()
	}
	return nil
}

func (r *Runner) waitForShell(sessionID string, sess *shellSession) {
	err := sess.cmd.Wait()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitStatus(exitErr)
		} else {
			code = 1
		}
	}
	r.removeSession(sessionID)
	r.release()
	close(sess.done)

	reason := "exit"
	if cr := sess.getCloseReason(); cr != "" {
		reason = cr
	} else if err != nil {
		reason = err.Error()
	}
	r.callbacks.OnClosed(sessionID, code, reason)
}

func (r *Runner) pipeOutput(sessionID string, reader io.Reader, sess *shellSession) {
	buf := bufio.NewReader(reader)
	tmp := make([]byte, 4096)
	for {
		n, err := buf.Read(tmp)
		if n > 0 {
			sess.signalActivity()
			data := make([]byte, n)
			copy(data, tmp[:n])
			r.callbacks.OnOutput(sessionID, data)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				r.log.Debug("shell output stream closed", "session", sessionID, "error", err)
			}
			return
		}
	}
}

func (r *Runner) idleWatch(sessionID string, sess *shellSession) {
	timeout := sess.idleTimeout
	if timeout <= 0 {
		return
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	reset := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(timeout)
	}

	for {
		select {
		case <-sess.ctx.Done():
			return
		case <-sess.done:
			return
		case <-sess.activityCh:
			reset()
		case <-timer.C:
			r.log.Info("shell idle timeout", "session", sessionID, "timeoutSec", int(timeout.Seconds()))
			_ = r.CloseShellWithReason(sessionID, "idle timeout")
			return
		}
	}
}

func (s *shellSession) signalActivity() {
	if s == nil || s.activityCh == nil {
		return
	}
	select {
	case s.activityCh <- struct{}{}:
	default:
	}
}

func (s *shellSession) setCloseReason(reason string) {
	s.closeReasonMu.Lock()
	defer s.closeReasonMu.Unlock()
	s.closeReason = strings.TrimSpace(reason)
}

func (s *shellSession) getCloseReason() string {
	s.closeReasonMu.Lock()
	defer s.closeReasonMu.Unlock()
	return s.closeReason
}

func (r *Runner) acquire(ctx context.Context) error {
	select {
	case r.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Runner) release() {
	select {
	case <-r.slots:
	default:
	}
}

func (r *Runner) getSession(sessionID string) *shellSession {
	r.sessionsMu.RLock()
	defer r.sessionsMu.RUnlock()
	return r.sessions[sessionID]
}

func (r *Runner) removeSession(sessionID string) *shellSession {
	r.sessionsMu.Lock()
	defer r.sessionsMu.Unlock()
	sess, ok := r.sessions[sessionID]
	if ok {
		delete(r.sessions, sessionID)
	}
	return sess
}

func (r *Runner) isAllowed(tokens []string) bool {
	r.allowedMu.RLock()
	allowedList := r.allowed
	r.allowedMu.RUnlock()
	if len(allowedList) == 0 {
		// No allowlist means no permitted commands, matching isAllowedCwd.
		// An agent config with no admin.allowed, a control plane pushing [],
		// and every configured entry failing to tokenize all reach here. The
		// control plane seeds a non-empty list and pushes it on connect.
		return false
	}
	cmdNorm := normalizeTokens(tokens)
	for _, allowed := range allowedList {
		allowedNorm := normalizeTokens(allowed)
		if len(cmdNorm) < len(allowedNorm) {
			continue
		}
		match := true
		for i := range allowedNorm {
			if cmdNorm[i] != allowedNorm[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func normalizeTokens(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, strings.ToLower(strings.TrimSpace(t)))
	}
	return out
}

func hasForbiddenShellChars(s string) bool {
	// Very conservative: disallow the typical shell metacharacters used for
	// chaining/expansion/redirection, even if quoted.
	//
	// This is defense-in-depth; the primary safety improvement is moving away from
	// `/bin/sh -c` entirely (done in the next hardening step).
	if strings.Contains(s, "&&") || strings.Contains(s, "||") {
		return true
	}
	for _, r := range s {
		switch r {
		case ';', '|', '`', '$', '\n', '\r':
			return true
		}
	}
	return false
}

func sanitizedEnv() []string {
	// Intentionally minimal, to reduce leakage of secrets into child processes.
	// Add variables here only when needed for basic command behavior.
	allow := []string{
		"PATH",
		"HOME",
		"USER",
		"LANG",
		"LC_ALL",
		"TERM",
		"TMPDIR",
		"TEMP",
		"SystemRoot", // Windows
		"ComSpec",    // Windows
	}
	out := make([]string, 0, len(allow))
	for _, key := range allow {
		if val, ok := os.LookupEnv(key); ok {
			out = append(out, key+"="+val)
		}
	}
	return out
}

func (r *Runner) allowRequest() bool {
	max := r.cfg.Admin.RateLimitMax
	if max == 0 {
		return true
	}
	// NewRunner refused a window of 0 or less while a limit is set.
	window := time.Duration(r.cfg.Admin.RateLimitWindowSec) * time.Second

	now := time.Now()
	r.rateMu.Lock()
	defer r.rateMu.Unlock()

	if r.rateWindowStart.IsZero() || now.Sub(r.rateWindowStart) >= window {
		r.rateWindowStart = now
		r.rateCount = 0
	}
	if r.rateCount >= max {
		return false
	}
	r.rateCount++
	return true
}

func (r *Runner) isAllowedCwd(absCwd string) bool {
	if len(r.cfg.Admin.AllowedCwds) == 0 {
		return false
	}
	for _, root := range r.cfg.Admin.AllowedCwds {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		absRoot = filepath.Clean(absRoot)
		if isWithin(absRoot, absCwd) {
			return true
		}
	}
	return false
}

func isWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	rel = filepath.Clean(rel)
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func exitStatus(err *exec.ExitError) int {
	if status, ok := err.Sys().(syscall.WaitStatus); ok {
		return status.ExitStatus()
	}
	return 1
}
