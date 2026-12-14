package fileops

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// newFileMode is what a file gets that wasn't there before, unless the upload names a mode.
const newFileMode os.FileMode = 0o644

// upload is one file on its way here. It is collected next to where it goes.
type upload struct {
	mu        sync.Mutex
	path      string
	size      int64
	written   int64
	mode      *os.FileMode
	overwrite bool
	file      *os.File
	idle      *time.Timer
}

// UploadManager takes in whole files. A file is put in its place in one go once all of it has
// come: whoever reads it sees the old or the new one.
type UploadManager struct {
	mu          sync.Mutex
	uploads     map[string]*upload
	idleTimeout time.Duration
}

// NewUploadManager creates a new upload manager.
func NewUploadManager() *UploadManager {
	return &UploadManager{uploads: make(map[string]*upload), idleTimeout: idleTimeout}
}

// StartUpload checks an upload before its content is sent, and returns the file it goes to: what
// path leads to, if that is a symbolic link. allowed decides whether that file may be written.
// A file that is there already keeps its owner, and its permissions unless modeStr names others.
func (m *UploadManager) StartUpload(requestID, path string, size int64, modeStr string, overwrite bool, allowed func(string) error) (string, error) {
	target, err := ValidatePath(path)
	if err != nil {
		return "", err
	}
	// Before a link is followed, so that nothing is told about files that aren't allowed.
	if err := allowed(target); err != nil {
		return "", err
	}
	if size < 0 {
		return "", fmt.Errorf("%w: a file can't have %d bytes", ErrInvalidUpload, size)
	}
	var mode *os.FileMode
	if modeStr != "" {
		parsed, err := parseMode(modeStr)
		if err != nil {
			return "", err
		}
		mode = &parsed
	}

	switch _, err := os.Lstat(target); {
	case err == nil:
		if !overwrite {
			return "", fmt.Errorf("%w: %s", ErrFileExists, target)
		}
		if target, err = replaceable(target, allowed); err != nil {
			return "", err
		}
	case !errors.Is(err, os.ErrNotExist):
		return "", err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.uploads[requestID]; exists {
		return "", ErrUploadInProgress
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", fmt.Errorf("create parent directory: %w", err)
	}
	// In the same directory, so that it can be renamed.
	file, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	u := &upload{path: target, size: size, mode: mode, overwrite: overwrite, file: file}
	// Without this, an upload whose sender went away would leave its file behind.
	u.idle = time.AfterFunc(m.idleTimeout, func() {
		if m.take(requestID, u) {
			u.discard()
		}
	})
	m.uploads[requestID] = u
	return target, nil
}

// WriteChunk takes the next part of a file. The parts have to come in order, so that none can be
// missing unnoticed.
func (m *UploadManager) WriteChunk(requestID string, offset int64, data []byte) error {
	u, ok := m.find(requestID)
	if !ok {
		return ErrUploadNotFound
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if offset != u.written {
		return fmt.Errorf("%w: content for byte %d came, but the next one is %d", ErrInvalidUpload, offset, u.written)
	}
	if int64(len(data)) > u.size-u.written {
		return fmt.Errorf("%w: more content came than the %d bytes announced", ErrInvalidUpload, u.size)
	}
	if _, err := u.file.Write(data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	u.written += int64(len(data))
	u.idle.Reset(m.idleTimeout)
	return nil
}

// FinishUpload puts an upload in its place, if all of it has come.
func (m *UploadManager) FinishUpload(requestID, checksum string) (Saved, error) {
	u, ok := m.find(requestID)
	// Only one caller gets it.
	if !ok || !m.take(requestID, u) {
		return Saved{}, ErrUploadNotFound
	}
	saved, placed, err := u.place(checksum)
	if !placed {
		u.discard()
	}
	return saved, err
}

// CancelUpload aborts an upload and cleans up. What is at its path stays as it is.
func (m *UploadManager) CancelUpload(requestID string) {
	if u, ok := m.find(requestID); ok && m.take(requestID, u) {
		u.discard()
	}
}

// CancelAll aborts every upload, for when nobody is left to finish them.
func (m *UploadManager) CancelAll() {
	m.mu.Lock()
	uploads := m.uploads
	m.uploads = make(map[string]*upload)
	m.mu.Unlock()
	for _, u := range uploads {
		u.idle.Stop()
		u.discard()
	}
}

func (m *UploadManager) find(requestID string) (*upload, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.uploads[requestID]
	return u, ok
}

// take removes an upload from the list, and tells whether it was still there.
func (m *UploadManager) take(requestID string, u *upload) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uploads[requestID] != u {
		return false
	}
	delete(m.uploads, requestID)
	u.idle.Stop()
	return true
}

func (u *upload) discard() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.file.Close()
	os.Remove(u.file.Name())
}

// place tells besides the error whether the file is in its place.
func (u *upload) place(checksum string) (saved Saved, placed bool, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.written != u.size {
		return Saved{}, false, fmt.Errorf("%w: only %d of %d bytes came", ErrInvalidUpload, u.written, u.size)
	}
	if checksum != "" {
		if err := u.verify(checksum); err != nil {
			return Saved{}, false, err
		}
	}
	if err := u.setAttributes(); err != nil {
		return Saved{}, false, err
	}
	if err := u.file.Sync(); err != nil {
		return Saved{}, false, fmt.Errorf("sync: %w", err)
	}
	if err := u.file.Close(); err != nil {
		return Saved{}, false, fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(u.file.Name(), u.path); err != nil {
		return Saved{}, false, fmt.Errorf("rename: %w", err)
	}
	saved, err = savedAt(u.path)
	return saved, true, err
}

func (u *upload) verify(checksum string) error {
	if _, err := u.file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek for checksum: %w", err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, u.file); err != nil {
		return fmt.Errorf("checksum read: %w", err)
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), checksum) {
		return ErrChecksumMismatch
	}
	return nil
}

// setAttributes gives the new file the owner and permissions of the one it replaces, as that is
// now and not when the upload began.
func (u *upload) setAttributes() error {
	mode := u.mode
	switch info, err := os.Lstat(u.path); {
	case err == nil:
		if !u.overwrite {
			return fmt.Errorf("%w: %s", ErrFileExists, u.path)
		}
		if err := checkReplaceable(info); err != nil {
			return err
		}
		old, err := os.Open(u.path)
		if err != nil {
			return err
		}
		defer old.Close()
		if info, err = old.Stat(); err != nil {
			return err
		}
		if err := keepAttributes(u.file, old, info); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	case mode == nil:
		standard := newFileMode
		mode = &standard
	}
	if mode == nil {
		return nil
	}
	if err := os.Chmod(u.file.Name(), *mode); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	return nil
}
