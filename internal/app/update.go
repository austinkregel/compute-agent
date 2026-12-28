package app

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/austinkregel/compute-agent/pkg/version"
)

// exitCodeRestart signals the supervisor to restart the agent on the new binary.
const exitCodeRestart = 10

// officialRepo is where the agent's own releases are.
const officialRepo = "austinkregel/compute-agent"

// githubAPI is another address in tests only.
var githubAPI = "https://api.github.com"

type updateResult struct {
	OK      bool
	Tag     string
	Variant string
	Error   string
	Detail  string
}

type ghRelease struct {
	TagName string    `json:"tag_name"`
	Assets  []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// checkForUpdates installs the newest official release if it is newer than this one.
func (a *Agent) checkForUpdates() {
	result := a.updateIfNewer(a.ctxOrBackground())
	switch {
	case result.OK:
	case result.Error == "not_newer", result.Error == "dev_build":
		a.log.Debug("no update", "reason", result.Error, "version", version.Version)
	case result.Error == "resolve_release":
		a.log.Debug("update check skipped", "reason", "no internet or GitHub unavailable", "error", result.Detail)
	default:
		a.log.Error("auto-update failed", "tag", result.Tag, "error", result.Error, "detail", result.Detail)
		a.emitUpdateResult(officialRepo, result)
	}
}

func (a *Agent) updateIfNewer(ctx context.Context) updateResult {
	current := version.Version
	// Builds of a developer are not replaced by releases.
	if strings.Contains(current, "dev") {
		return updateResult{OK: false, Error: "dev_build", Detail: "this is a development build: " + current}
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tag, archiveName, archiveURL, checksumsURL, err := resolveLatestAsset(resolveCtx, officialRepo, "", "")
	if err != nil {
		return updateResult{OK: false, Error: "resolve_release", Detail: err.Error()}
	}
	if !version.IsNewer(tag, current) {
		return updateResult{OK: false, Tag: tag, Error: "not_newer", Detail: "this is " + current}
	}
	a.log.Info("update available", "current", current, "latest", tag)
	return a.installAsset(ctx, tag, archiveName, archiveURL, checksumsURL)
}

// runUpdateChecks looks for a newer release from time to time: a connection can last for weeks.
func (a *Agent) runUpdateChecks(ctx context.Context) {
	hours := a.cfg.UpdateCheckIntervalHours
	if hours <= 0 {
		hours = 12
	}
	ticker := time.NewTicker(time.Duration(hours) * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.checkForUpdates()
		}
	}
}

// emitUpdateResult is best effort. After an update on Unix it doesn't run: the new agent does.
func (a *Agent) emitUpdateResult(repo string, result updateResult) {
	if err := a.transport.Emit("agent_update_result", map[string]any{
		"ok":      result.OK,
		"repo":    repo,
		"tag":     result.Tag,
		"variant": result.Variant,
		"error":   result.Error,
		"detail":  result.Detail,
		"ts":      time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		a.log.Error("failed to emit agent_update_result", "error", err)
	}
}

// trySelfUpdate downloads and installs a new agent binary.
// If desiredVariant is non-empty, it downloads that variant instead of the current one.
func (a *Agent) trySelfUpdate(ctx context.Context, repo string, desiredTag string, desiredVariant string) updateResult {
	tag, archiveName, archiveURL, checksumsURL, err := resolveLatestAsset(ctx, repo, desiredTag, desiredVariant)
	if err != nil {
		return updateResult{OK: false, Tag: desiredTag, Variant: desiredVariant, Error: "resolve_release", Detail: err.Error()}
	}
	return a.installAsset(ctx, tag, archiveName, archiveURL, checksumsURL)
}

// installAsset downloads what resolveLatestAsset found, checks it, and restarts the agent on it.
func (a *Agent) installAsset(ctx context.Context, tag, archiveName, archiveURL, checksumsURL string) updateResult {
	if !a.updating.TryLock() {
		return updateResult{OK: false, Tag: tag, Error: "busy", Detail: "an update is running already"}
	}
	defer a.updating.Unlock()

	// Nothing else says that the download is what was released.
	if checksumsURL == "" {
		return updateResult{OK: false, Tag: tag, Error: "checksum", Detail: fmt.Sprintf("release %s has no checksums.txt, so it can't be checked", tag)}
	}

	exePath, err := os.Executable()
	if err != nil {
		return updateResult{OK: false, Error: "executable", Detail: err.Error()}
	}
	exePath, _ = filepath.EvalSymlinks(exePath)

	a.log.Info("downloading agent release asset", "tag", tag, "asset", archiveName)
	tmpDir, err := os.MkdirTemp("", "compute-agent-update-*")
	if err != nil {
		return updateResult{OK: false, Tag: tag, Error: "tempdir", Detail: err.Error()}
	}
	defer os.RemoveAll(tmpDir) // best-effort

	archivePath := filepath.Join(tmpDir, archiveName)
	if err := downloadToFile(ctx, archiveURL, archivePath); err != nil {
		return updateResult{OK: false, Tag: tag, Error: "download", Detail: err.Error()}
	}

	if err := verifyArchiveChecksum(ctx, checksumsURL, archiveName, archivePath); err != nil {
		return updateResult{OK: false, Tag: tag, Error: "checksum", Detail: err.Error()}
	}

	newBinPath := filepath.Join(tmpDir, "compute-agent.new")
	if runtime.GOOS == "windows" {
		newBinPath += ".exe"
	}
	if err := extractExpectedBinary(archivePath, newBinPath); err != nil {
		return updateResult{OK: false, Tag: tag, Error: "extract", Detail: err.Error()}
	}

	// The swapped-in binary is started with this process's environment (the
	// unix exec and the windows console spawn below pass os.Environ()), so the
	// preflight runs with it too.
	if res := installVerified(ctx, newBinPath, exePath, a.cfgPath, os.Environ(), preflightTimeout); !res.OK {
		res.Tag = tag
		if res.Error == "preflight" {
			a.log.Error("update refused: the new release cannot use this machine's config",
				"tag", tag, "config", a.cfgPath, "detail", res.Detail)
		}
		return res
	}

	a.log.Info("agent binary updated; restarting", "path", exePath, "tag", tag)

	// Re-exec on unix to pick up the new binary.
	if runtime.GOOS != "windows" {
		// Best-effort: flush logs, then exec.
		// Exec never returns if successful.
		_ = syscall.Exec(exePath, os.Args, os.Environ())
		return updateResult{OK: true, Tag: tag, Detail: "exec failed unexpectedly"}
	}

	// Under the SCM, exit and let it restart on the new binary.
	if runningAsService() {
		a.log.Info("update staged; exiting for service restart", "tag", tag)
		time.Sleep(250 * time.Millisecond)
		os.Exit(exitCodeRestart)
		return updateResult{OK: true, Tag: tag}
	}

	// Interactive/console: spawn the new process in its own group and exit.
	cmd := exec.Command(exePath, os.Args[1:]...)
	cmd.Env = os.Environ()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = windowsRestartAttr()
	if err := cmd.Start(); err != nil {
		return updateResult{OK: false, Tag: tag, Error: "restart", Detail: err.Error()}
	}

	newPID := cmd.Process.Pid
	a.log.Info("started new process", "pid", newPID)

	// Verify the new process started successfully before exiting.
	// Use a goroutine to wait for the process; if it exits quickly, that's a failure.
	processExited := make(chan error, 1)
	go func() {
		processExited <- cmd.Wait()
	}()

	// Wait a short time to see if process exits immediately (indicates failure)
	select {
	case err := <-processExited:
		// Process exited quickly - this is bad
		errMsg := "new process exited immediately"
		if err != nil {
			errMsg = fmt.Sprintf("new process exited with error: %v", err)
		}
		return updateResult{OK: false, Tag: tag, Error: "restart", Detail: errMsg}
	case <-time.After(1 * time.Second):
		// Process is still running after 1 second - good!
		a.log.Info("new process verified running", "pid", newPID)
	}

	// Small delay to reduce reconnect thrash if the supervisor restarts too.
	// Note: If managed by supervisor, supervisor will restart when this process exits.
	// The new binary is already in place, so supervisor will start the new version.
	// However, we've already started the new process manually, so supervisor may
	// see two processes briefly. This is acceptable as supervisor should handle it.
	time.Sleep(250 * time.Millisecond)
	os.Exit(0)
	return updateResult{OK: true, Tag: tag}
}

// preflightTimeout bounds how long a downloaded binary may take to check the
// config before the install is refused.
const preflightTimeout = 30 * time.Second

// preflightStderrLimit bounds how much of a refusing binary's stderr is kept
// for the update result.
const preflightStderrLimit = 4096

// installVerified stages newBinPath next to exePath, has the staged copy check
// cfgPath with --check-config, and only when that exits 0 swaps it into place.
// On any failure the running executable is left as it was and the staged copy
// is removed. The staged copy is what runs the check, not newBinPath, because
// it sits where the agent already runs from: a temp dir may be mounted noexec,
// which would refuse every update for a reason that has nothing to do with the
// config.
func installVerified(ctx context.Context, newBinPath, exePath, cfgPath string, env []string, timeout time.Duration) updateResult {
	installTmp := exePath + ".new"
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(installTmp), ".exe") {
		installTmp += ".exe"
	}
	if err := copyFileAtomic(newBinPath, installTmp, 0o755); err != nil {
		return updateResult{OK: false, Error: "stage", Detail: err.Error()}
	}

	if err := preflightBinary(ctx, installTmp, cfgPath, env, timeout); err != nil {
		if rmErr := os.Remove(installTmp); rmErr != nil {
			return updateResult{OK: false, Error: "preflight", Detail: fmt.Sprintf("%v (and removing the staged binary %s failed: %v)", err, installTmp, rmErr)}
		}
		return updateResult{OK: false, Error: "preflight", Detail: err.Error()}
	}

	// Swap into place (best-effort on windows).
	if err := swapExecutable(exePath, installTmp); err != nil {
		return updateResult{OK: false, Error: "install", Detail: err.Error()}
	}
	return updateResult{OK: true}
}

// preflightBinary runs binPath --check-config --config cfgPath with env and
// returns nil only if it exits 0 within timeout. A release older than the
// flag exits non-zero on the unknown flag, so it is refused too.
func preflightBinary(ctx context.Context, binPath, cfgPath string, env []string, timeout time.Duration) error {
	if strings.TrimSpace(cfgPath) == "" {
		return errors.New("the running agent does not know which config file it was started with, so the new binary cannot be checked against it")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stderr := &cappedBuffer{limit: preflightStderrLimit}
	cmd := exec.CommandContext(ctx, binPath, "--check-config", "--config", cfgPath)
	cmd.Env = env
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	// Do not wait on output pipes held open by anything the binary started.
	cmd.WaitDelay = time.Second

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s --check-config: %w", binPath, err)
	}
	err := cmd.Wait()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%s --check-config did not finish within %v: %w; stderr: %s", binPath, timeout, ctxErr, stderr.String())
	}
	if err != nil {
		return fmt.Errorf("%s --check-config refused config %s (%v): %s", binPath, cfgPath, err, stderr.String())
	}
	return nil
}

// cappedBuffer keeps the first limit bytes written to it and notes whether
// more were dropped.
type cappedBuffer struct {
	buf       strings.Builder
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	switch {
	case room <= 0:
		c.truncated = c.truncated || len(p) > 0
	case len(p) > room:
		c.buf.Write(p[:room])
		c.truncated = true
	default:
		c.buf.Write(p)
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	s := strings.TrimSpace(c.buf.String())
	if c.truncated {
		s += fmt.Sprintf(" [stderr cut at %d bytes]", c.limit)
	}
	return s
}

// resolveLatestAsset finds the download URL for the specified variant.
// If variant is empty, it uses the current binary's variant.
func resolveLatestAsset(ctx context.Context, repo string, desiredTag string, variant string) (tag string, assetName string, assetURL string, checksumsURL string, err error) {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return "", "", "", "", errors.New("repo required")
	}
	api := fmt.Sprintf("%s/repos/%s/releases/latest", githubAPI, repo)
	rel, err := fetchGitHubRelease(ctx, api)
	if err != nil {
		return "", "", "", "", err
	}
	tag = strings.TrimSpace(rel.TagName)
	if tag == "" {
		return "", "", "", "", errors.New("missing tag_name from GitHub release API")
	}
	if desiredTag != "" && desiredTag != tag {
		// If a specific tag was requested and doesn't match latest, we still proceed with latest
		// (this endpoint is intended to be "update to newest").
	}

	// Build asset name based on variant
	platform := fmt.Sprintf("compute-agent-%s-%s", runtime.GOOS, runtime.GOARCH)
	if variant == "kiosk" {
		platform += "-kiosk"
	}
	// Note: "headless" variant has no suffix (it's the default)

	if runtime.GOOS == "windows" {
		assetName = fmt.Sprintf("%s-%s.zip", platform, tag)
	} else {
		assetName = fmt.Sprintf("%s-%s.tar.gz", platform, tag)
	}

	for _, a := range rel.Assets {
		if a.Name == "checksums.txt" {
			checksumsURL = a.BrowserDownloadURL
		}
		if a.Name == assetName {
			assetURL = a.BrowserDownloadURL
		}
	}
	if assetURL == "" {
		return tag, assetName, "", checksumsURL, fmt.Errorf("no matching asset for %s variant %q (wanted %q)", platform, variant, assetName)
	}
	return tag, assetName, assetURL, checksumsURL, nil
}

func fetchGitHubRelease(ctx context.Context, url string) (*ghRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "compute-agent-updater")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("github api %s: %s: %s", url, resp.Status, strings.TrimSpace(string(b)))
	}
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func downloadToFile(ctx context.Context, url string, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "compute-agent-updater")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("download %s: %s: %s", url, resp.Status, strings.TrimSpace(string(b)))
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, resp.Body); err != nil {
		return err
	}
	return f.Sync()
}

func verifyArchiveChecksum(ctx context.Context, checksumsURL, archiveName, archivePath string) error {
	tmp, err := os.CreateTemp("", "checksums-*.txt")
	if err != nil {
		return err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())
	if err := downloadToFile(ctx, checksumsURL, tmp.Name()); err != nil {
		return err
	}
	data, err := os.ReadFile(tmp.Name())
	if err != nil {
		return err
	}
	want := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(parts[0]))
		name := strings.TrimSpace(parts[len(parts)-1])
		if name == archiveName {
			want = sum
			break
		}
	}
	if want == "" {
		return fmt.Errorf("checksums.txt missing entry for %q", archiveName)
	}

	got, err := sha256FileHex(archivePath)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("sha256 mismatch for %s: got %s want %s", archiveName, got, want)
	}
	return nil
}

func sha256FileHex(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func extractExpectedBinary(archivePath, outPath string) error {
	if strings.HasSuffix(archivePath, ".zip") {
		return extractFromZip(archivePath, outPath)
	}
	if strings.HasSuffix(archivePath, ".tar.gz") {
		return extractFromTarGz(archivePath, outPath)
	}
	return fmt.Errorf("unsupported archive format: %s", archivePath)
}

// expectedBinaryName returns the binary name to look for in the archive.
// Archives contain the binary named by platform, optionally with -kiosk suffix.
func expectedBinaryName() string {
	return expectedBinaryNameForVariant("")
}

// expectedBinaryNameForVariant returns the expected binary name for the given variant.
func expectedBinaryNameForVariant(variant string) string {
	base := fmt.Sprintf("compute-agent-%s-%s", runtime.GOOS, runtime.GOARCH)
	if variant == "kiosk" {
		base += "-kiosk"
	}
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

func extractFromTarGz(archivePath, outPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	want := expectedBinaryName()
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if h == nil || h.Name == "" {
			continue
		}
		name := filepath.Base(h.Name)
		if name != want {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("unexpected tar entry type for %s", h.Name)
		}
		if h.Size <= 0 || h.Size > 200*1024*1024 {
			return fmt.Errorf("unexpected binary size %d", h.Size)
		}
		return writeFromReaderAtomic(outPath, tr, 0o755)
	}
	return fmt.Errorf("binary %q not found in tar.gz", want)
}

func extractFromZip(archivePath, outPath string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()
	want := expectedBinaryName()
	for _, f := range zr.File {
		if f == nil {
			continue
		}
		if filepath.Base(f.Name) != want {
			continue
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if f.UncompressedSize64 == 0 || f.UncompressedSize64 > 200*1024*1024 {
			return fmt.Errorf("unexpected binary size %d", f.UncompressedSize64)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer rc.Close()
		return writeFromReaderAtomic(outPath, rc, 0o755)
	}
	return fmt.Errorf("binary %q not found in zip", want)
}

func writeFromReaderAtomic(dest string, r io.Reader, mode os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, filepath.Base(dest)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(tmpName)
	}()
	if runtime.GOOS != "windows" {
		_ = tmp.Chmod(mode)
	}
	if _, err := io.Copy(tmp, r); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		// Windows doesn't allow rename-over-existing; attempt remove+rename.
		_ = os.Remove(dest)
		if err2 := os.Rename(tmpName, dest); err2 != nil {
			return err
		}
	}
	return nil
}

func copyFileAtomic(src, dest string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeFromReaderAtomic(dest, in, mode)
}

func swapExecutable(exePath, stagedPath string) error {
	if runtime.GOOS == "windows" {
		// Windows cannot overwrite a running executable. Use a rename pattern:
		// move current exe to .old (handle remains valid for running process),
		// then move staged into place.
		oldPath := exePath + ".old"
		// Best-effort cleanup of previous .old file.
		_ = os.Remove(oldPath)
		// Best-effort rename of current executable to .old (may fail if already moved).
		_ = os.Rename(exePath, oldPath)
		// Put the new one in place.
		if err := os.Rename(stagedPath, exePath); err != nil {
			// Fall back to copy-over if rename still fails.
			if err2 := copyFileAtomic(stagedPath, exePath, 0o755); err2 != nil {
				return err
			}
			_ = os.Remove(stagedPath)
		}
		return nil
	}

	// Unix: we can remove the running binary and rename over it.
	_ = os.Remove(exePath)
	if err := os.Rename(stagedPath, exePath); err != nil {
		// If rename failed, try copy-over then cleanup.
		if err2 := copyFileAtomic(stagedPath, exePath, 0o755); err2 != nil {
			return err
		}
		_ = os.Remove(stagedPath)
	}
	_ = os.Chmod(exePath, 0o755)
	return nil
}

func cleanupOldExecutables(exePath string) {
	if runtime.GOOS != "windows" {
		return
	}
	dir := filepath.Dir(exePath)
	base := filepath.Base(exePath)
	oldPath := filepath.Join(dir, base+".old")
	// Best-effort cleanup; ignore errors.
	_ = os.Remove(oldPath)
}

// trySwitchVariant downloads and switches to a different variant.
// If the new binary fails to start, it automatically reverts to the original.
func (a *Agent) trySwitchVariant(ctx context.Context, repo string, tag string, targetVariant string) updateResult {
	exePath, err := os.Executable()
	if err != nil {
		return updateResult{OK: false, Variant: targetVariant, Error: "executable", Detail: err.Error()}
	}
	exePath, _ = filepath.EvalSymlinks(exePath)

	// Store the original binary for potential rollback
	backupPath := exePath + ".backup"
	if err := copyFileAtomic(exePath, backupPath, 0o755); err != nil {
		return updateResult{OK: false, Variant: targetVariant, Error: "backup", Detail: err.Error()}
	}
	defer os.Remove(backupPath) // Cleanup backup on success

	a.log.Info("switching agent variant", "target", targetVariant, "repo", repo, "tag", tag)

	// Download the new variant
	result := a.trySelfUpdate(ctx, repo, tag, targetVariant)
	if !result.OK {
		// Download/install failed, backup still in place
		return result
	}

	// The new binary is installed. On Unix, we'll exec() to it.
	// On Windows, we start a new process.
	// If the new process fails quickly, we need to rollback.

	if runtime.GOOS == "windows" {
		// Under the SCM, exit and let it restart on the new variant. Spawning
		// here would leave both the child and the restarted instance running.
		if runningAsService() {
			os.Remove(backupPath)
			a.log.Info("variant switched; exiting for service restart", "variant", targetVariant)
			time.Sleep(250 * time.Millisecond)
			os.Exit(exitCodeRestart)
			return updateResult{OK: true, Variant: targetVariant, Tag: result.Tag}
		}

		// Interactive/console: start the new process and monitor it.
		cmd := exec.Command(exePath, os.Args[1:]...)
		cmd.Env = os.Environ()
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = windowsRestartAttr()
		if err := cmd.Start(); err != nil {
			a.log.Error("failed to start new variant", "error", err)
			// Rollback
			_ = copyFileAtomic(backupPath, exePath, 0o755)
			return updateResult{OK: false, Variant: targetVariant, Error: "start_failed", Detail: err.Error()}
		}

		// Monitor for quick exit (failure)
		processExited := make(chan error, 1)
		go func() {
			processExited <- cmd.Wait()
		}()

		select {
		case err := <-processExited:
			// Process exited quickly - this is a failure, rollback
			a.log.Error("new variant exited immediately, rolling back", "error", err)
			_ = copyFileAtomic(backupPath, exePath, 0o755)
			errMsg := "new variant exited immediately"
			if err != nil {
				errMsg = fmt.Sprintf("new variant exited with error: %v", err)
			}
			return updateResult{OK: false, Variant: targetVariant, Error: "variant_failed", Detail: errMsg}
		case <-time.After(2 * time.Second):
			// Process is still running after 2 seconds - success!
			a.log.Info("new variant running successfully", "pid", cmd.Process.Pid)
			// Remove backup since we're successful
			os.Remove(backupPath)
			time.Sleep(250 * time.Millisecond)
			os.Exit(0)
		}
	}

	// Unix: exec() to the new binary
	// Remove backup before exec since we can't cleanup after
	os.Remove(backupPath)
	a.log.Info("exec to new variant", "path", exePath)
	_ = syscall.Exec(exePath, os.Args, os.Environ())

	// If exec fails, we can't easily rollback since we'd need the backup
	// This is a rare edge case
	return updateResult{OK: true, Variant: targetVariant, Tag: result.Tag}
}

// validateKioskBinary checks if a kiosk binary can actually start.
// This is used during startup fallback logic.
func validateKioskBinary(binPath string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Start the binary with a special flag that makes it exit immediately after init
	cmd := exec.CommandContext(ctx, binPath, "--validate-only")
	output, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("validation timed out after %v", timeout)
	}

	if err != nil {
		return fmt.Errorf("validation failed: %v: %s", err, string(output))
	}

	return nil
}
