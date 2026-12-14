//go:build !windows

package fileops

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// accessList is where Linux keeps a file's access control list.
const accessList = "system.posix_acl_access"

// systemAttributes are the ones that macOS gives files by itself, to note which program wrote
// them and which may read them. Nobody else can set them, and a new file gets its own.
var systemAttributes = []string{"com.apple.provenance", "com.apple.macl"}

// fileID is the file's inode, which is another one once the file was replaced.
func fileID(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Ino)
	}
	return 0
}

func hardLinks(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Nlink)
	}
	return 1
}

// keepAttributes gives a file that replaces another one its owner, permissions and extended
// attributes (among them access control lists), other than the systemAttributes. It fails rather
// than leave one of them out.
func keepAttributes(file, old *os.File, info os.FileInfo) error {
	want, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the file's owner is not known")
	}
	now, err := file.Stat()
	if err != nil {
		return err
	}
	if has, ok := now.Sys().(*syscall.Stat_t); !ok || has.Uid != want.Uid || has.Gid != want.Gid {
		if err := file.Chown(int(want.Uid), int(want.Gid)); err != nil {
			return fmt.Errorf("keep the file's owner: %w", err)
		}
	}
	// After the owner: changing that clears some of the permissions.
	special := os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if err := file.Chmod(info.Mode() & (os.ModePerm | special)); err != nil {
		return fmt.Errorf("keep the file's permissions: %w", err)
	}
	names, err := attributeNames(old)
	if err != nil {
		return fmt.Errorf("read the file's extended attributes: %w", err)
	}
	if !slices.Contains(names, accessList) {
		// The directory gave it one that can let in more people than the old file did.
		if _, err := attribute(file, accessList); err == nil {
			if err := unix.Fremovexattr(int(file.Fd()), accessList); err != nil {
				return fmt.Errorf("drop the directory's access control list: %w", err)
			}
		}
	}
	for _, name := range names {
		if slices.Contains(systemAttributes, name) {
			continue
		}
		value, err := attribute(old, name)
		if err != nil {
			return fmt.Errorf("read the attribute %s: %w", name, err)
		}
		// The system sets some by itself, and only it may.
		if has, err := attribute(file, name); err == nil && bytes.Equal(has, value) {
			continue
		}
		if err := unix.Fsetxattr(int(file.Fd()), name, value, 0); err != nil {
			return fmt.Errorf("keep the attribute %s: %w", name, err)
		}
	}
	return nil
}

func attributeNames(file *os.File) ([]string, error) {
	list, err := attributeData(func(to []byte) (int, error) { return unix.Flistxattr(int(file.Fd()), to) })
	if errors.Is(err, unix.ENOTSUP) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range bytes.Split(list, []byte{0}) {
		if len(name) > 0 {
			names = append(names, string(name))
		}
	}
	return names, nil
}

func attribute(file *os.File, name string) ([]byte, error) {
	return attributeData(func(to []byte) (int, error) { return unix.Fgetxattr(int(file.Fd()), name, to) })
}

// attributeData reads what get gives, which tells the size when it has no room.
func attributeData(get func([]byte) (int, error)) ([]byte, error) {
	for {
		size, err := get(nil)
		if err != nil || size == 0 {
			return nil, err
		}
		data := make([]byte, size)
		size, err = get(data)
		if errors.Is(err, unix.ERANGE) {
			// It grew in between.
			continue
		}
		if err != nil {
			return nil, err
		}
		return data[:size], nil
	}
}

// syncDir makes sure that a renamed file outlasts a power cut.
func syncDir(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Sync(); err != nil && !errors.Is(err, unix.EINVAL) {
		return err
	}
	return nil
}
