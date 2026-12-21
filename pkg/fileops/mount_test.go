package fileops

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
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

func TestWriteInPlace_KeepsTheFileAndCutsItShort(t *testing.T) {
	path, version := patchFile(t, "old content that is longer than the new one")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := writeInPlace(path, version, []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	check(t, path, "new")
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("the file was replaced by another one, want the same file written over")
	}
	if saved.Path != path || saved.Size != 3 || saved.Version != versionOf(t, path) {
		t.Errorf("saved = %+v", saved)
	}
}

func TestWriteInPlace_RefusesWhenTheFileWasChanged(t *testing.T) {
	path, version := patchFile(t, "abc")
	if err := os.WriteFile(path, []byte("abcd"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := writeInPlace(path, version, []byte("new")); !errors.Is(err, ErrStale) {
		t.Fatalf("err = %v, want ErrStale", err)
	}
	check(t, path, "abcd")
}

func TestWriteInPlace_DoesNotCreateAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	if _, err := writeInPlace(path, "", []byte("new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want not exist", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file was created: %v", err)
	}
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

func TestRewrite_WritesInPlaceAtAMountPoint(t *testing.T) {
	path, version := spacedFile(t, "old content that is longer than the new one")
	useMountTable(t, path)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Through a link, which Rewrite follows before it looks the file up.
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Rewrite(link, version, []byte("new")); err != nil {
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

func TestRewrite_ReplacesWhatIsNoMountPoint(t *testing.T) {
	path, version := spacedFile(t, "old")
	// Its directory is a mount point, which a rename within it does not disturb.
	useMountTable(t, filepath.Dir(path))
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Rewrite(path, version, []byte("new")); err != nil {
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

func TestRewrite_FailsWhenTheMountTableCantBeRead(t *testing.T) {
	path, version := patchFile(t, "old")
	setMountInfoPath(t, filepath.Join(t.TempDir(), "missing"))
	if _, err := Rewrite(path, version, []byte("new")); err == nil || !strings.Contains(err.Error(), "mount table") {
		t.Fatalf("err = %v, want one about the mount table", err)
	}
	check(t, path, "old")
}

func TestRewrite_FailsOnAMalformedMountTable(t *testing.T) {
	path, version := patchFile(t, "old")
	table := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(table, []byte("not a mount table\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setMountInfoPath(t, table)
	if _, err := Rewrite(path, version, []byte("new")); err == nil {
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
