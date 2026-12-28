package fileops

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// A mountinfo table as Linux writes it, with escapes for a space, a tab, a newline and a
// backslash.
const sampleMountInfo = `22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
25 22 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
1250 1240 8:2 /srv/agent/agent-config.json /data/agent\040config.json rw,relatime - ext4 /dev/sda2 rw
1251 1240 8:2 /srv/x /mnt/tab\011and\012newline rw,relatime master:3 - ext4 /dev/sda2 rw
1252 1240 8:2 /srv/y /mnt/back\134slash rw,relatime shared:4 master:5 - ext4 /dev/sda2 rw
`

func TestParseMountPoints_DecodesEscapes(t *testing.T) {
	points, err := parseMountPoints(strings.NewReader(sampleMountInfo))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"/":                       true,
		"/proc":                   true,
		"/data/agent config.json": true,
		"/mnt/tab\tand\nnewline":  true,
		`/mnt/back\slash`:         true,
	}
	if !reflect.DeepEqual(points, want) {
		t.Fatalf("points = %#v, want %#v", points, want)
	}
}

func TestParseMountPoints_RefusesWhatIsNoMountTable(t *testing.T) {
	for name, table := range map[string]string{
		"empty":           "",
		"too few fields":  "22 1 8:2 / /\n",
		"no separator":    "22 1 8:2 / / rw,relatime shared:1 ext4 /dev/sda2 rw\n",
		"short escape":    "22 1 8:2 / /a\\04 rw - ext4 /dev/sda2 rw\n",
		"no octal escape": "22 1 8:2 / /a\\08x rw - ext4 /dev/sda2 rw\n",
		"escape too big":  "22 1 8:2 / /a\\777 rw - ext4 /dev/sda2 rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			if points, err := parseMountPoints(strings.NewReader(table)); err == nil {
				t.Fatalf("no error, points = %#v", points)
			}
		})
	}
}

func TestReplace_AtAMountPointRefusesWhenTheFileWasChanged(t *testing.T) {
	path, version := patchFile(t, "abc")
	useMountTable(t, path)
	if err := os.WriteFile(path, []byte("abcd"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Replace(path, version, []byte("new")); !errors.Is(err, ErrStale) {
		t.Fatalf("err = %v, want ErrStale", err)
	}
	check(t, path, "abcd")
}

func TestReplace_DoesNotCreateAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	useMountTable(t, path)
	if _, err := Replace(path, "", []byte("new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want not exist", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file was created: %v", err)
	}
}

// sameFileAfter runs write and fails unless the file at path is still the same file after it.
func sameFileAfter(t *testing.T, path string, write func()) {
	t.Helper()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	write()
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("a mount point was renamed over, want it written in place")
	}
}

// readOnlyDir takes write permission away from the directory path is in, as in a container
// whose root is read-only and whose one writable file is bind-mounted.
func readOnlyDir(t *testing.T, path string) {
	t.Helper()
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
}

// stagingIn makes the temporary directory one of the test's own, and returns it.
func stagingIn(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// Unix reads TMPDIR; Windows reads TMP, then TEMP.
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, dir)
	}
	if got := os.TempDir(); filepath.Clean(got) != filepath.Clean(dir) {
		t.Fatalf("os.TempDir() = %q after pointing it at %q", got, dir)
	}
	return dir
}

func noneLeftIn(t *testing.T, dir string) {
	t.Helper()
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range left {
		t.Errorf("a staged copy was left behind: %s", e.Name())
	}
}

// A patch at a mount point is collected outside the file's directory and copied in.
func TestPatch_WritesInPlaceAtAMountPoint(t *testing.T) {
	staging := stagingIn(t)
	path, version := spacedFile(t, "hello world")
	useMountTable(t, path)
	readOnlyDir(t, path)
	sameFileAfter(t, path, func() {
		saved, err := send(NewPatchManager(), path, version, []Edit{{Offset: 0, RemoveLen: 5, InsertLen: 3}}, "bye")
		if err != nil {
			t.Fatal(err)
		}
		if saved.Size != int64(len("bye world")) || saved.Version != versionOf(t, path) {
			t.Errorf("saved = %+v", saved)
		}
	})
	check(t, path, "bye world")
	noneLeftIn(t, staging)
}

// An upload over a mount point is copied into it, and a mode it names is set on the file.
func TestUpload_WritesInPlaceAtAMountPoint(t *testing.T) {
	staging := stagingIn(t)
	path, _ := spacedFile(t, "old content that is longer")
	useMountTable(t, path)
	readOnlyDir(t, path)
	m := NewUploadManager()
	sameFileAfter(t, path, func() {
		if _, err := m.StartUpload("u", path, 3, "0600", true, anywhere); err != nil {
			t.Fatal(err)
		}
		if err := m.WriteChunk("u", 0, []byte("new")); err != nil {
			t.Fatal(err)
		}
		if _, err := m.FinishUpload("u", ""); err != nil {
			t.Fatal(err)
		}
	})
	check(t, path, "new")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	noneLeftIn(t, staging)
}

// escapeMountPath writes a path the way the kernel does in mountinfo.
func escapeMountPath(p string) string {
	return strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`).Replace(p)
}

// useMountTable makes the mount table a file listing points as mount points.
func useMountTable(t *testing.T, points ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n")
	for _, p := range points {
		b.WriteString("1250 22 8:2 /srv/file ")
		b.WriteString(escapeMountPath(filepath.ToSlash(p)))
		b.WriteString(" rw,relatime - ext4 /dev/sda2 rw\n")
	}
	table := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(table, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	setMountInfoPath(t, table)
}

func setMountInfoPath(t *testing.T, path string) {
	t.Helper()
	old := mountInfoPath
	mountInfoPath = path
	t.Cleanup(func() { mountInfoPath = old })
}

// spacedFile is a file in a directory whose name has a space, which mountinfo escapes.
func spacedFile(t *testing.T, content string) (path, version string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, "agent data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "agent-config.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, versionOf(t, path)
}

func TestReplace_WritesInPlaceAtAMountPoint(t *testing.T) {
	path, version := spacedFile(t, "old content that is longer than the new one")
	useMountTable(t, path)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Through a link, which Replace follows before it looks the file up.
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Replace(link, version, []byte("new")); err != nil {
		t.Fatal(err)
	}
	check(t, path, "new")
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("a mount point was renamed over, want it written in place")
	}
}

func TestReplace_RenamesOverWhatIsNoMountPoint(t *testing.T) {
	path, version := spacedFile(t, "old")
	// Its directory is a mount point, which a rename within it does not disturb.
	useMountTable(t, filepath.Dir(path))
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Replace(path, version, []byte("new")); err != nil {
		t.Fatal(err)
	}
	check(t, path, "new")
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("the file was written in place, want it replaced in one go")
	}
}

func TestReplace_FailsWhenTheMountTableCantBeRead(t *testing.T) {
	path, version := patchFile(t, "old")
	setMountInfoPath(t, filepath.Join(t.TempDir(), "missing"))
	if _, err := Replace(path, version, []byte("new")); err == nil || !strings.Contains(err.Error(), "mount table") {
		t.Fatalf("err = %v, want one about the mount table", err)
	}
	check(t, path, "old")
}

func TestReplace_FailsOnAMalformedMountTable(t *testing.T) {
	path, version := patchFile(t, "old")
	table := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(table, []byte("not a mount table\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setMountInfoPath(t, table)
	if _, err := Replace(path, version, []byte("new")); err == nil {
		t.Fatal("no error")
	}
	check(t, path, "old")
}

// The real table, where this test runs on Linux; elsewhere there is none and the path is empty.
func TestMountInfoPath_ReadableWhereSet(t *testing.T) {
	if mountInfoPath == "" {
		if _, err := isMountPoint("/anything"); err != nil {
			t.Fatal(err)
		}
		return
	}
	points, err := func() (map[string]bool, error) {
		f, err := os.Open(mountInfoPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return parseMountPoints(f)
	}()
	if err != nil {
		t.Fatal(err)
	}
	if !points["/"] {
		t.Fatalf("/ is not among the mount points: %#v", points)
	}
}
