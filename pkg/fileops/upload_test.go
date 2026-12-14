package fileops

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func unforced(path string) error { return CheckPathPolicy(path, false) }

func TestUploadManager_AtomicWrite(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "uploaded.txt")
	content := []byte("Hello, World!")

	mgr := NewUploadManager()

	// Start upload
	_, err := mgr.StartUpload("req1", testFile, int64(len(content)), "0644", true, unforced)
	if err != nil {
		t.Fatalf("StartUpload failed: %v", err)
	}

	// Verify temp file exists (and final file doesn't yet)
	if _, err := os.Stat(testFile); !os.IsNotExist(err) {
		t.Error("Final file should not exist yet")
	}

	// Write chunk
	err = mgr.WriteChunk("req1", 0, content)
	if err != nil {
		t.Fatalf("WriteChunk failed: %v", err)
	}

	// Finish upload
	saved, err := mgr.FinishUpload("req1", "")
	if err != nil {
		t.Fatalf("FinishUpload failed: %v", err)
	}
	if saved.Path != testFile {
		t.Errorf("FinishUpload path = %q, want %q", saved.Path, testFile)
	}
	if saved.Size != int64(len(content)) {
		t.Errorf("FinishUpload size = %d, want %d", saved.Size, len(content))
	}

	// Verify file exists with correct content
	data, err := os.ReadFile(testFile)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(data) != string(content) {
		t.Errorf("File content = %q, want %q", string(data), string(content))
	}
}

func TestUploadManager_BlocksHardDenyPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skipping Unix path tests on Windows")
	}

	mgr := NewUploadManager()

	_, err := mgr.StartUpload("req1", "/dev/testfile", 100, "", true, unforced)
	if err != ErrHardDeny {
		t.Errorf("StartUpload to /dev = %v, want %v", err, ErrHardDeny)
	}
}

func TestUploadManager_RequiresForceForDangerous(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skipping Unix path tests on Windows")
	}

	mgr := NewUploadManager()

	// Without force
	_, err := mgr.StartUpload("req1", "/usr/local/bin/testfile", 100, "", true, unforced)
	if err != ErrDangerousPath {
		t.Errorf("StartUpload to /usr without force = %v, want %v", err, ErrDangerousPath)
	}
}

func TestUploadManager_DuplicateRequestId(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "test.txt")

	mgr := NewUploadManager()

	// Start first upload
	_, err := mgr.StartUpload("req1", testFile, 100, "", true, unforced)
	if err != nil {
		t.Fatalf("First StartUpload failed: %v", err)
	}

	// Try to start another with same request ID
	_, err = mgr.StartUpload("req1", testFile, 100, "", true, unforced)
	if err != ErrUploadInProgress {
		t.Errorf("Duplicate StartUpload = %v, want %v", err, ErrUploadInProgress)
	}

	// Clean up
	mgr.CancelUpload("req1")
}

func TestUploadManager_NotFound(t *testing.T) {
	mgr := NewUploadManager()

	err := mgr.WriteChunk("nonexistent", 0, []byte("data"))
	if err != ErrUploadNotFound {
		t.Errorf("WriteChunk nonexistent = %v, want %v", err, ErrUploadNotFound)
	}

	_, err = mgr.FinishUpload("nonexistent", "")
	if err != ErrUploadNotFound {
		t.Errorf("FinishUpload nonexistent = %v, want %v", err, ErrUploadNotFound)
	}
}

func TestUploadManager_ChecksumVerification(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "checksum.txt")
	content := []byte("Hello, World!")
	// SHA256 of "Hello, World!"
	correctChecksum := "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"
	wrongChecksum := "0000000000000000000000000000000000000000000000000000000000000000"

	mgr := NewUploadManager()

	// Upload with correct checksum
	_, err := mgr.StartUpload("req1", testFile, int64(len(content)), "", true, unforced)
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.WriteChunk("req1", 0, content)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mgr.FinishUpload("req1", correctChecksum)
	if err != nil {
		t.Errorf("FinishUpload with correct checksum = %v, want nil", err)
	}

	// Upload with wrong checksum
	_, err = mgr.StartUpload("req2", testFile, int64(len(content)), "", true, unforced)
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.WriteChunk("req2", 0, content)
	if err != nil {
		t.Fatal(err)
	}
	_, err = mgr.FinishUpload("req2", wrongChecksum)
	if err != ErrChecksumMismatch {
		t.Errorf("FinishUpload with wrong checksum = %v, want %v", err, ErrChecksumMismatch)
	}
}

func TestUploadManager_CancelUpload(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "cancel.txt")

	mgr := NewUploadManager()

	// Start an upload
	_, err := mgr.StartUpload("req-cancel", testFile, 100, "", true, unforced)
	if err != nil {
		t.Fatal(err)
	}

	// Cancel the upload
	mgr.CancelUpload("req-cancel")

	// Trying to write to cancelled upload should fail
	err = mgr.WriteChunk("req-cancel", 0, []byte("data"))
	if err != ErrUploadNotFound {
		t.Errorf("WriteChunk after cancel = %v, want %v", err, ErrUploadNotFound)
	}

	// Cancel on non-existent request should not panic
	mgr.CancelUpload("non-existent")
}

func TestUploadManager_MultipleChunks(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "multi.txt")

	mgr := NewUploadManager()

	_, err := mgr.StartUpload("req-multi", testFile, 13, "", true, unforced)
	if err != nil {
		t.Fatal(err)
	}

	// Write chunks at different offsets
	err = mgr.WriteChunk("req-multi", 0, []byte("Hello"))
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.WriteChunk("req-multi", 5, []byte(", "))
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.WriteChunk("req-multi", 7, []byte("World!"))
	if err != nil {
		t.Fatal(err)
	}

	saved, err := mgr.FinishUpload("req-multi", "")
	if err != nil {
		t.Fatalf("FinishUpload: %v", err)
	}
	if saved.Path != testFile {
		t.Errorf("path = %q, want %q", saved.Path, testFile)
	}
	if saved.Size != 13 {
		t.Errorf("size = %d, want %d", saved.Size, 13)
	}

	// Verify content
	content, err := os.ReadFile(testFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "Hello, World!" {
		t.Errorf("content = %q, want %q", string(content), "Hello, World!")
	}
}

func TestUploadManager_FileExistsNoOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "exists.txt")

	// Create existing file
	if err := os.WriteFile(testFile, []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := NewUploadManager()

	// Without overwrite, should fail
	_, err := mgr.StartUpload("req1", testFile, 10, "", false, unforced)
	if err == nil {
		t.Error("expected error when file exists and overwrite=false")
	}
}

func TestUploadManager_CustomMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode tests not portable to Windows")
	}

	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "custom_mode.txt")

	mgr := NewUploadManager()

	_, err := mgr.StartUpload("req-mode", testFile, 5, "0755", true, unforced)
	if err != nil {
		t.Fatal(err)
	}

	err = mgr.WriteChunk("req-mode", 0, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = mgr.FinishUpload("req-mode", "")
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(testFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("mode = %o, want %o", info.Mode().Perm(), 0o755)
	}
}

func TestUploadManager_InvalidMode(t *testing.T) {
	tmpDir := t.TempDir()
	testFile := filepath.Join(tmpDir, "bad_mode.txt")

	mgr := NewUploadManager()

	_, err := mgr.StartUpload("req-badmode", testFile, 5, "invalid", true, unforced)
	if err != ErrInvalidMode {
		t.Errorf("StartUpload with invalid mode = %v, want %v", err, ErrInvalidMode)
	}
}

// put does what a client does.
func put(m *UploadManager, path, content, mode string) (Saved, error) {
	if _, err := m.StartUpload("r", path, int64(len(content)), mode, true, anywhere); err != nil {
		return Saved{}, err
	}
	for at := 0; at < len(content); at += 7 {
		if err := m.WriteChunk("r", int64(at), []byte(content[at:min(at+7, len(content))])); err != nil {
			return Saved{}, err
		}
	}
	return m.FinishUpload("r", "")
}

func TestUpload_FailsUnlessEveryByteCame(t *testing.T) {
	for name, tt := range map[string]struct {
		size   int64
		chunks map[int64]string
	}{
		"the end is missing":      {10, map[int64]string{0: "12345"}},
		"all of it is missing":    {10, nil},
		"too much came":           {3, map[int64]string{0: "12345"}},
		"the start is missing":    {10, map[int64]string{5: "67890"}},
		"twice the same":          {5, map[int64]string{0: "12345", 1: "2345"}},
		"a part is for elsewhere": {10, map[int64]string{0: "12345", 1: "67890"}},
	} {
		t.Run(name, func(t *testing.T) {
			path, _ := patchFile(t, "as it was")
			m := NewUploadManager()
			if _, err := m.StartUpload("r", path, tt.size, "", true, anywhere); err != nil {
				t.Fatal(err)
			}
			var failed error
			for _, at := range []int64{0, 1, 5} {
				if chunk, ok := tt.chunks[at]; ok && failed == nil {
					failed = m.WriteChunk("r", at, []byte(chunk))
				}
			}
			if failed != nil {
				m.CancelUpload("r")
			} else {
				_, failed = m.FinishUpload("r", "")
			}
			if !errors.Is(failed, ErrInvalidUpload) || ErrorCode(failed) != "invalid" {
				t.Errorf("err = %v", failed)
			}
			check(t, path, "as it was")
		})
	}
}

func TestUpload_AnEmptyFile(t *testing.T) {
	path, _ := patchFile(t, "as it was")
	saved, err := put(NewUploadManager(), path, "", "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, path, "")
	if saved != (Saved{Path: path, Version: versionOf(t, path)}) {
		t.Errorf("saved = %+v", saved)
	}
}

func TestUpload_WritesToTheFileALinkLeadsTo(t *testing.T) {
	path, _ := patchFile(t, "abc")
	dir := filepath.Dir(path)
	link := filepath.Join(dir, "link")
	if err := os.Symlink("file.txt", link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	m := NewUploadManager()
	saved, err := put(m, link, "the new text", "")
	if err != nil || saved.Path != path {
		t.Fatalf("saved = %+v, %v", saved, err)
	}
	check(t, path, "the new text")
	if to, err := os.Readlink(link); err != nil || to != "file.txt" {
		t.Errorf("the link leads to %q now: %v", to, err)
	}

	// Both the link and the file have to be allowed.
	denied := errors.New("denied")
	for _, not := range []string{link, path} {
		_, err := m.StartUpload("r", link, 1, "", true, func(asked string) error {
			if asked == not {
				return denied
			}
			return nil
		})
		if !errors.Is(err, denied) {
			t.Errorf("without %s allowed: %v", not, err)
		}
	}
	// A link to nothing is no new file.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := put(m, link, "x", ""); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a link to nothing: %v", err)
	}
	if _, err := m.StartUpload("r", dir, 1, "", true, anywhere); !errors.Is(err, ErrIsDirectory) {
		t.Errorf("a directory: %v", err)
	}
	waitForNone(t, link)
}

func TestUpload_DoesNotReplaceWhatAppearedMeanwhile(t *testing.T) {
	path, _ := patchFile(t, "")
	path += ".new"
	m := NewUploadManager()
	if _, err := m.StartUpload("r", path, 0, "", false, anywhere); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("someone else's"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.FinishUpload("r", ""); !errors.Is(err, ErrFileExists) || ErrorCode(err) != "exists" {
		t.Errorf("err = %v", err)
	}
	check(t, path, "someone else's")
}

func TestUpload_LeavesNothingBehindWhenNothingMoreComes(t *testing.T) {
	path, _ := patchFile(t, "as it was")
	m := NewUploadManager()
	m.idleTimeout = 300 * time.Millisecond
	if _, err := m.StartUpload("r", path, 10, "", true, anywhere); err != nil {
		t.Fatal(err)
	}
	// It goes on for as long as something comes.
	for i := range 4 {
		time.Sleep(100 * time.Millisecond)
		if err := m.WriteChunk("r", int64(i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	waitForNone(t, path)
	if _, err := m.FinishUpload("r", ""); !errors.Is(err, ErrUploadNotFound) {
		t.Errorf("err = %v", err)
	}
	check(t, path, "as it was")
}

func TestUpload_CancelAllLeavesNothingBehind(t *testing.T) {
	path, _ := patchFile(t, "as it was")
	m := NewUploadManager()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := m.StartUpload(id, path, 10, "", true, anywhere); err != nil {
			t.Fatal(err)
		}
	}
	m.CancelAll()
	check(t, path, "as it was")
	if err := m.WriteChunk("a", 0, []byte("x")); !errors.Is(err, ErrUploadNotFound) {
		t.Errorf("err = %v", err)
	}
}

func waitForNone(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		names, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		left := 0
		for _, name := range names {
			if strings.HasPrefix(name.Name(), ".upload-") {
				left++
			}
		}
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d uploads are still there", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
