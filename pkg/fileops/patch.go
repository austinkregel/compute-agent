package fileops

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// MaxPatchInsert is the most text one patch can put into a file. It is held in memory until
	// the patch is finished.
	MaxPatchInsert int64 = 32 << 20
	// maxPatches is how many patches can be open at a time.
	maxPatches = 8
	// idleTimeout drops a patch or an upload whose sender went away.
	idleTimeout = 5 * time.Minute
)

var (
	ErrStale         = errors.New("the file was changed by someone else")
	ErrInvalidPatch  = errors.New("invalid patch")
	ErrPatchNotFound = errors.New("no patch in progress for this request")
	ErrPatchExists   = errors.New("a patch is already in progress for this request")
	ErrPatchesBusy   = errors.New("too many patches in progress")
	ErrNotRegular    = errors.New("only regular files can be changed")
	ErrHardLinked    = errors.New("the file has other names (hard links), which would keep the old content")
)

// Edit replaces RemoveLen bytes at Offset, counted in the file as it was, by InsertLen new ones.
type Edit struct {
	Offset    int64 `json:"offset"`
	RemoveLen int64 `json:"removeLen"`
	InsertLen int64 `json:"insertLen"`
}

// Version names one state of a file. It is another one as soon as the file's size or time of
// change differ, or the file was replaced. Clients only compare it.
func Version(info os.FileInfo) string {
	return fmt.Sprintf("%x-%x-%x", info.Size(), info.ModTime().UnixNano(), fileID(info))
}

// Saved is what a file is after it was written.
type Saved struct {
	Path    string
	Size    int64
	Version string
}

type patch struct {
	mu      sync.Mutex
	path    string
	version string
	edits   []Edit
	insert  []byte
	total   int64
	idle    *time.Timer
}

// PatchManager changes parts of files, so that a client only sends what is new. The file is
// replaced in one go: whoever reads it sees the old or the new one, also after a crash.
type PatchManager struct {
	mu          sync.Mutex
	patches     map[string]*patch
	idleTimeout time.Duration
	// beforeReplace is for tests: it runs once the new file is written.
	beforeReplace func()
}

func NewPatchManager() *PatchManager {
	return &PatchManager{patches: make(map[string]*patch), idleTimeout: idleTimeout}
}

// Start checks a patch before its text is sent, and returns the file it goes to: what path leads
// to, if that is a symbolic link. allowed decides whether that file may be changed. version is
// the one the edits were made for.
func (m *PatchManager) Start(requestID, path, version string, edits []Edit, allowed func(string) error) (string, error) {
	clean, err := ValidatePath(path)
	if err != nil {
		return "", err
	}
	// Before the link is followed, so that nothing is told about files that aren't allowed.
	if err := allowed(clean); err != nil {
		return "", err
	}
	if version == "" {
		return "", fmt.Errorf("%w: it must name the version of the file it is for", ErrInvalidPatch)
	}
	target, err := replaceable(clean, allowed)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", err
	}
	if Version(info) != version {
		return "", ErrStale
	}
	total, err := checkEdits(edits, info.Size())
	if err != nil {
		return "", err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.patches[requestID]; exists {
		return "", ErrPatchExists
	}
	if len(m.patches) >= maxPatches {
		return "", ErrPatchesBusy
	}
	p := &patch{path: target, version: version, edits: edits, total: total}
	p.idle = time.AfterFunc(m.idleTimeout, func() { m.drop(requestID, p) })
	m.patches[requestID] = p
	return target, nil
}

// WriteChunk takes some of the new text of all edits, one after another. Offset counts in that
// text. The chunks have to come in order, so that none can be missing unnoticed.
func (m *PatchManager) WriteChunk(requestID string, offset int64, data []byte) error {
	m.mu.Lock()
	p, exists := m.patches[requestID]
	m.mu.Unlock()
	if !exists {
		return ErrPatchNotFound
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if offset != int64(len(p.insert)) {
		return fmt.Errorf("%w: text for byte %d came, but the next one is %d", ErrInvalidPatch, offset, len(p.insert))
	}
	if int64(len(data)) > p.total-offset {
		return fmt.Errorf("%w: more text came than the edits insert", ErrInvalidPatch)
	}
	p.insert = append(p.insert, data...)
	p.idle.Reset(m.idleTimeout)
	return nil
}

// Finish applies a patch. It takes as long as copying the file does.
func (m *PatchManager) Finish(requestID string) (Saved, error) {
	m.mu.Lock()
	p, exists := m.patches[requestID]
	m.mu.Unlock()
	if !exists {
		return Saved{}, ErrPatchNotFound
	}
	// Only one caller gets it.
	if !m.drop(requestID, p) {
		return Saved{}, ErrPatchNotFound
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if int64(len(p.insert)) != p.total {
		return Saved{}, fmt.Errorf("%w: only %d of %d new bytes came", ErrInvalidPatch, len(p.insert), p.total)
	}
	return p.apply(m.beforeReplace)
}

// Cancel drops a patch. The file stays as it is.
func (m *PatchManager) Cancel(requestID string) {
	m.mu.Lock()
	p, exists := m.patches[requestID]
	m.mu.Unlock()
	if exists {
		m.drop(requestID, p)
	}
}

// drop forgets a patch, and tells whether it was still there.
func (m *PatchManager) drop(requestID string, p *patch) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.patches[requestID] != p {
		return false
	}
	delete(m.patches, requestID)
	p.idle.Stop()
	return true
}

// replaceable follows path to the file it leads to, and makes sure that this file can be replaced
// by a new version of itself.
func replaceable(path string, allowed func(string) error) (string, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if err := allowed(target); err != nil {
		return "", err
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", err
	}
	if err := checkReplaceable(info); err != nil {
		return "", err
	}
	// Replacing a file only needs rights to its directory. A file that can't be written to
	// must not be changed that way.
	file, err := os.OpenFile(target, os.O_WRONLY, 0)
	if err != nil {
		return "", err
	}
	return target, file.Close()
}

// savedAt makes sure that a file that was just put in its place stays there, and describes it.
func savedAt(path string) (Saved, error) {
	if err := syncDir(filepath.Dir(path)); err != nil {
		return Saved{}, fmt.Errorf("the file was changed, but that may not outlast a power cut: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return Saved{}, err
	}
	return Saved{Path: path, Size: info.Size(), Version: Version(info)}, nil
}

func checkReplaceable(info os.FileInfo) error {
	if info.IsDir() {
		return ErrIsDirectory
	}
	if !info.Mode().IsRegular() {
		return ErrNotRegular
	}
	if hardLinks(info) > 1 {
		return ErrHardLinked
	}
	return nil
}

// checkEdits makes sure that edits are in order and inside of a file of that size, and returns
// how much text they insert.
func checkEdits(edits []Edit, size int64) (int64, error) {
	if len(edits) == 0 {
		return 0, fmt.Errorf("%w: it has no edits", ErrInvalidPatch)
	}
	var end, total int64
	for i, edit := range edits {
		switch {
		case edit.Offset < end:
			return 0, fmt.Errorf("%w: edit %d starts before the one ahead of it ends", ErrInvalidPatch, i)
		case edit.Offset > size || edit.RemoveLen < 0 || edit.RemoveLen > size-edit.Offset:
			return 0, fmt.Errorf("%w: edit %d is not inside of the file", ErrInvalidPatch, i)
		case edit.InsertLen < 0:
			return 0, fmt.Errorf("%w: edit %d inserts less than nothing", ErrInvalidPatch, i)
		case edit.InsertLen > MaxPatchInsert-total:
			return 0, fmt.Errorf("%w: it inserts more than %d bytes", ErrFileTooLarge, MaxPatchInsert)
		}
		end = edit.Offset + edit.RemoveLen
		total += edit.InsertLen
	}
	return total, nil
}

func (p *patch) apply(beforeReplace func()) (Saved, error) {
	return replaceFile(p.path, p.version, p.writeTo, beforeReplace)
}

// Replace puts data in place of the file at path the way a patch does: in one go, so that whoever
// reads the file sees the old or the new one, also after a crash, and the new one keeps the old
// one's owner, permissions and access control list; except at a mount point, which is written in
// place (see stagingDir). A symbolic link is followed to the file it leads to. version is what
// Version gave for the file when the caller read it; if the file is another one now, nothing is
// written and the error is ErrStale.
func Replace(path, version string, data []byte) (Saved, error) {
	target, err := replaceable(path, func(string) error { return nil })
	if err != nil {
		return Saved{}, err
	}
	return replaceFile(target, version, func(file, _ *os.File, _ int64) error {
		if _, err := file.Write(data); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		return nil
	}, nil)
}

// replaceFile replaces the file at path, which must still be at version, by what write puts in a
// new file: renamed over it, or, at a mount point, copied into it (see stagingDir). write is given
// the old file and its size.
func replaceFile(path, version string, write func(file, old *os.File, size int64) error, beforeReplace func()) (Saved, error) {
	old, err := os.Open(path)
	if err != nil {
		return Saved{}, err
	}
	defer old.Close()
	info, err := old.Stat()
	if err != nil {
		return Saved{}, err
	}
	if err := checkReplaceable(info); err != nil {
		return Saved{}, err
	}
	if Version(info) != version {
		return Saved{}, ErrStale
	}

	dir, mounted, err := stagingDir(path)
	if err != nil {
		return Saved{}, err
	}
	file, err := os.CreateTemp(dir, ".patch-*")
	if err != nil {
		return Saved{}, fmt.Errorf("create the new file: %w", err)
	}
	renamed := false
	defer func() {
		if !renamed {
			file.Close()
			os.Remove(file.Name())
		}
	}()
	if err := write(file, old, info.Size()); err != nil {
		return Saved{}, err
	}
	// Written in place, a mount point keeps its own.
	if !mounted {
		if err := keepAttributes(file, old, info); err != nil {
			return Saved{}, err
		}
	}
	if err := file.Sync(); err != nil {
		return Saved{}, fmt.Errorf("sync: %w", err)
	}
	if beforeReplace != nil {
		beforeReplace()
	}
	// Copying can take a while.
	now, err := os.Stat(path)
	if err != nil {
		return Saved{}, err
	}
	if Version(now) != version {
		return Saved{}, ErrStale
	}
	if err := old.Close(); err != nil {
		return Saved{}, err
	}
	if mounted {
		if err := overwrite(path, file); err != nil {
			return Saved{}, err
		}
		return describe(path)
	}
	if err := file.Close(); err != nil {
		return Saved{}, fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return Saved{}, fmt.Errorf("replace the file: %w", err)
	}
	renamed = true
	return savedAt(path)
}

// writeTo writes the patched text of old.
func (p *patch) writeTo(file, old *os.File, size int64) error {
	copyTo := func(from, to int64) error {
		if from == to {
			return nil
		}
		if _, err := old.Seek(from, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.CopyN(file, old, to-from); err != nil {
			return fmt.Errorf("copy: %w", err)
		}
		return nil
	}
	var at int64
	insert := p.insert
	for _, edit := range p.edits {
		if err := copyTo(at, edit.Offset); err != nil {
			return err
		}
		if _, err := file.Write(insert[:edit.InsertLen]); err != nil {
			return fmt.Errorf("write: %w", err)
		}
		insert = insert[edit.InsertLen:]
		at = edit.Offset + edit.RemoveLen
	}
	return copyTo(at, size)
}

// ErrorCode names the reason why reading or writing failed, for clients to act on.
func ErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrIsDirectory):
		return "is_dir"
	case errors.Is(err, ErrFileTooLarge):
		return "too_large"
	case errors.Is(err, ErrStale):
		return "stale"
	case errors.Is(err, ErrDangerousPath):
		return "force_required"
	case errors.Is(err, ErrHardDeny), errors.Is(err, os.ErrPermission):
		return "permission"
	case errors.Is(err, os.ErrNotExist):
		return "not_found"
	case errors.Is(err, ErrHardLinked), errors.Is(err, ErrNotRegular):
		return "unsupported"
	case errors.Is(err, ErrFileExists):
		return "exists"
	case errors.Is(err, ErrInvalidPatch), errors.Is(err, ErrPatchNotFound), errors.Is(err, ErrPatchExists),
		errors.Is(err, ErrInvalidUpload), errors.Is(err, ErrUploadNotFound), errors.Is(err, ErrUploadInProgress),
		errors.Is(err, ErrChecksumMismatch), errors.Is(err, ErrInvalidMode):
		return "invalid"
	default:
		return "io"
	}
}
