//go:build !windows

package fileops

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPatch_KeepsPermissionsAndAttributes(t *testing.T) {
	path, _ := patchFile(t, "abc")
	for _, mode := range []os.FileMode{0o600, 0o755, 0o664 | os.ModeSetgid} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setxattr(path, "user.note", []byte("kept"), 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
			t.Fatal(err)
		}
		note := make([]byte, 10)
		size, noteErr := unix.Getxattr(path, "user.note", note)
		if _, err := send(NewPatchManager(), path, versionOf(t, path), []Edit{{Offset: 0, RemoveLen: 1, InsertLen: 1}}, "x"); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != mode {
			t.Errorf("%v became %v", mode, info.Mode())
		}
		if noteErr != nil {
			t.Logf("no extended attributes here: %v", noteErr)
			continue
		}
		again := make([]byte, 10)
		if n, err := unix.Getxattr(path, "user.note", again); err != nil || !bytes.Equal(again[:n], note[:size]) {
			t.Errorf("the attribute is %q now: %v", again[:max(n, 0)], err)
		}
	}
	check(t, path, "xbc")
}

func TestPatch_KeepsTheGroup(t *testing.T) {
	path, _ := patchFile(t, "abc")
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group == os.Getgid() || os.Chown(path, -1, group) != nil {
			continue
		}
		if _, err := send(NewPatchManager(), path, versionOf(t, path), []Edit{{Offset: 0, RemoveLen: 1}}, ""); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Sys().(*syscall.Stat_t).Gid; int(got) != group {
			t.Fatalf("group %d became %d", group, got)
		}
		return
	}
	t.Skip("this account is in one group only")
}

func TestPatch_DoesNotTakeOverTheDirectorysAccessList(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux has these lists as attributes")
	}
	path, version := patchFile(t, "abc")
	// What "setfacl -d -m u:65534:rwx" sets: owner, that user, group, mask and others.
	list := []byte{2, 0, 0, 0}
	for _, entry := range [][8]byte{
		{1, 0, 7, 0, 0xff, 0xff, 0xff, 0xff},
		{2, 0, 7, 0, 0xfe, 0xff, 0, 0},
		{4, 0, 5, 0, 0xff, 0xff, 0xff, 0xff},
		{16, 0, 7, 0, 0xff, 0xff, 0xff, 0xff},
		{32, 0, 5, 0, 0xff, 0xff, 0xff, 0xff},
	} {
		list = append(list, entry[:]...)
	}
	if err := unix.Setxattr(filepath.Dir(path), "system.posix_acl_default", list, 0); err != nil {
		t.Skipf("no access control lists here: %v", err)
	}
	if _, err := send(NewPatchManager(), path, version, []Edit{{Offset: 0, RemoveLen: 1}}, ""); err != nil {
		t.Fatal(err)
	}
	if size, err := unix.Getxattr(path, accessList, nil); err == nil {
		t.Fatalf("it has one of %d bytes", size)
	}
	if info, err := os.Stat(path); err != nil || info.Mode() != 0o644 {
		t.Fatalf("%v %v", info.Mode(), err)
	}
}

func TestPatch_RefusesFilesWithOtherNames(t *testing.T) {
	path, version := patchFile(t, "abc")
	if err := os.Link(path, path+".2"); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if _, err := send(NewPatchManager(), path, version, []Edit{{Offset: 0, RemoveLen: 1}}, ""); !errors.Is(err, ErrHardLinked) {
		t.Fatal(err)
	}
	check(t, path, "abc")
}

func TestPatch_RefusesFilesThatCantBeWrittenTo(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write to all of them")
	}
	path, _ := patchFile(t, "abc")
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := send(NewPatchManager(), path, versionOf(t, path), []Edit{{Offset: 0, RemoveLen: 1}}, ""); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	check(t, path, "abc")
}

func TestPatch_NoticesAReplacedFileOfTheSameSizeAndTime(t *testing.T) {
	path, version := patchFile(t, "abc")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".new", []byte("ABC"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path+".new", info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if _, err := send(NewPatchManager(), path, version, []Edit{{Offset: 0, RemoveLen: 1}}, ""); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	check(t, path, "ABC")
}

func TestPatch_RefusesPipes(t *testing.T) {
	path, version := patchFile(t, "abc")
	pipe := path + ".pipe"
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("no pipes here: %v", err)
	}
	if _, err := send(NewPatchManager(), pipe, version, []Edit{{Offset: 0, InsertLen: 1}}, "x"); !errors.Is(err, ErrNotRegular) {
		t.Fatal(err)
	}
}
