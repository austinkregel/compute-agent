package fileops

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// mountInfoPath is the kernel's list of this process's mounts. It is empty where there is no
// such list, and then no file counts as a mount point. Tests point it at a file of their own.
var mountInfoPath = func() string {
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		return "/proc/self/mountinfo"
	}
	return ""
}()

// Rewrite puts data in place of the file at path. A symbolic link is followed to the file it
// leads to. Normally that is Replace, which no reader or crash can catch halfway. A file that is
// itself a mount point, such as a single file bind-mounted into a container, can't be renamed
// over (the kernel answers EBUSY), so it is written in place instead: whoever reads it while it
// is written, or after a crash in the middle, may find it cut short or mixed. On Linux the mount
// table decides; if it can't be read, nothing is written. version is what Version gave for the
// file when the caller read it; if the file is another one now, nothing is written and the
// error is ErrStale.
func Rewrite(path, version string, data []byte) (Saved, error) {
	target, err := rewriteTarget(path)
	if err != nil {
		return Saved{}, err
	}
	mounted, err := isMountPoint(target)
	if err != nil {
		return Saved{}, err
	}
	if mounted {
		return writeInPlace(target, version, data)
	}
	return Replace(target, version, data)
}

// rewriteTarget is the absolute path of the file that path leads to.
func rewriteTarget(path string) (string, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Abs(target)
}

// isMountPoint tells whether target, an absolute path without symbolic links, is listed as a
// mount point in the mount table.
func isMountPoint(target string) (bool, error) {
	if mountInfoPath == "" {
		return false, nil
	}
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return false, fmt.Errorf("read the mount table to tell whether the file is a mount point: %w", err)
	}
	defer f.Close()
	points, err := parseMountPoints(f)
	if err != nil {
		return false, fmt.Errorf("read the mount table %s: %w", mountInfoPath, err)
	}
	return points[filepath.Clean(target)], nil
}

// parseMountPoints reads the mount points out of a mountinfo table (proc(5)): the fifth field of
// each line, with the kernel's octal escapes (\040 for a space) decoded.
func parseMountPoints(r io.Reader) (map[string]bool, error) {
	points := map[string]bool{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		separator := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator < 0 {
			return nil, fmt.Errorf("line %d is not a mountinfo entry", line)
		}
		point, err := unescapeMountPath(fields[4])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		points[filepath.Clean(point)] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if line == 0 {
		return nil, errors.New("the mount table is empty")
	}
	return points, nil
}

// unescapeMountPath decodes the three-digit octal escapes the kernel writes for a space, tab,
// newline and backslash in a path.
func unescapeMountPath(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+3 >= len(s) {
			return "", fmt.Errorf("unfinished escape in %q", s)
		}
		value := 0
		for _, c := range s[i+1 : i+4] {
			if c < '0' || c > '7' {
				return "", fmt.Errorf("invalid escape in %q", s)
			}
			value = value*8 + int(c-'0')
		}
		if value > 0xff {
			return "", fmt.Errorf("invalid escape in %q", s)
		}
		b.WriteByte(byte(value))
		i += 3
	}
	return b.String(), nil
}

// writeInPlace overwrites the file at path with data, keeping the file itself (its inode, owner,
// permissions and any other names it has): it writes from the start, cuts the file to the new
// length and syncs it.
func writeInPlace(path, version string, data []byte) (Saved, error) {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return Saved{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Saved{}, err
	}
	if info.IsDir() {
		return Saved{}, ErrIsDirectory
	}
	if !info.Mode().IsRegular() {
		return Saved{}, ErrNotRegular
	}
	if Version(info) != version {
		return Saved{}, ErrStale
	}
	if _, err := file.WriteAt(data, 0); err != nil {
		return Saved{}, fmt.Errorf("write in place: %w", err)
	}
	if err := file.Truncate(int64(len(data))); err != nil {
		return Saved{}, fmt.Errorf("truncate: %w", err)
	}
	if err := file.Sync(); err != nil {
		return Saved{}, fmt.Errorf("sync: %w", err)
	}
	if err := file.Close(); err != nil {
		return Saved{}, fmt.Errorf("close: %w", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		return Saved{}, err
	}
	return Saved{Path: path, Size: after.Size(), Version: Version(after)}, nil
}
