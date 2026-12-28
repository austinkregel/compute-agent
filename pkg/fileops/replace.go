package fileops

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Replace gives an existing file new content in one go: after a crash it has the old or the new
// one. The owner, permissions and extended attributes stay, and a symbolic link still leads to
// it. A file that can't be written to is left alone.
func Replace(path string, data []byte) error {
	target, err := replaceable(path, func(string) error { return nil })
	if err != nil {
		return err
	}
	old, err := os.Open(target)
	if err != nil {
		return err
	}
	defer old.Close()
	info, err := old.Stat()
	if err != nil {
		return err
	}
	return putInPlace(target, data, func(file *os.File) error {
		if err := keepAttributes(file, old, info); err != nil {
			return err
		}
		// Windows doesn't replace a file that is open.
		return old.Close()
	})
}

// WritePrivate writes a file that only its owner can read, in one go, whether it was there before
// or not. When root writes it, it belongs to whoever has the file that like names, the file that
// was there, or the folder: the first of these that exists.
func WritePrivate(path string, data []byte, like string) error {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	return putInPlace(path, data, func(file *os.File) error {
		if err := file.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
			return err
		}
		for _, owner := range []string{like, path, filepath.Dir(path)} {
			if owner == "" {
				continue
			}
			info, err := os.Stat(owner)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			return giveTo(file, info)
		}
		return nil
	})
}

func putInPlace(path string, data []byte, prepare func(*os.File) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("create the new file: %w", err)
	}
	done := false
	defer func() {
		if !done {
			file.Close()
			os.Remove(file.Name())
		}
	}()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := prepare(file); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("put the file in its place: %w", err)
	}
	done = true
	_, err = savedAt(path)
	return err
}
