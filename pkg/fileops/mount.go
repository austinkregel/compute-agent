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

// stagingDir is where the new contents of the file at target are collected before they take
// its place. That is beside the file, so that a rename puts them there in one go, which no reader
// or crash can catch halfway. A file that is itself a mount point, such as a single file
// bind-mounted into a container, can't be renamed over (the kernel answers EBUSY), and the
// directory it sits in may not be writable; its new contents are collected in the temporary
// directory and copied into it (see overwrite). On Linux the mount table decides; if it can't be
// read, the error says so and nothing is written. target has no symbolic links in it.
func stagingDir(target string) (dir string, mounted bool, err error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", false, err
	}
	mounted, err = isMountPoint(abs)
	if err != nil {
		return "", false, err
	}
	if mounted {
		return os.TempDir(), true, nil
	}
	return filepath.Dir(target), false, nil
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

// overwrite copies staged's contents into the file at path from its start, cuts the file to
// that length and syncs it. The file stays the same file (its inode, owner, permissions and any
// other names), which a mount point needs; but whoever reads it meanwhile, or after a crash in
// the middle, may find it cut short or mixed.
func overwrite(path string, staged *os.File) error {
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("read the new content: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	n, err := io.Copy(file, staged)
	if err != nil {
		return fmt.Errorf("write in place (the file may now be cut short or mixed): %w", err)
	}
	if err := file.Truncate(n); err != nil {
		return fmt.Errorf("cut the file to its new length (it may still hold old content at its end): %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	return file.Close()
}

// describe says what the file at path is now.
func describe(path string) (Saved, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Saved{}, err
	}
	return Saved{Path: path, Size: info.Size(), Version: Version(info)}, nil
}
