package fileops

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func anywhere(string) error { return nil }

func patchFile(t *testing.T, content string) (path, version string) {
	t.Helper()
	// Without links in it, as macOS has in its own.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "file.txt")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, versionOf(t, path)
}

func versionOf(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return Version(info)
}

// check fails unless the file has that content and nothing was left beside it.
func check(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("the file has %d bytes %.80q, want %d bytes %.80q", len(got), got, len(want), want)
	}
	for _, names := range []string{".patch-*", ".upload-*"} {
		left, err := filepath.Glob(filepath.Join(filepath.Dir(path), names))
		if err != nil {
			t.Fatal(err)
		}
		if len(left) > 0 {
			t.Fatalf("left behind: %v", left)
		}
	}
}

// send does what a client does.
func send(m *PatchManager, path, version string, edits []Edit, text string) (Saved, error) {
	if _, err := m.Start("r", path, version, edits, anywhere); err != nil {
		return Saved{}, err
	}
	for at := 0; at < len(text); at += 7 {
		if err := m.WriteChunk("r", int64(at), []byte(text[at:min(at+7, len(text))])); err != nil {
			return Saved{}, err
		}
	}
	return m.Finish("r")
}

func TestPatch_ReplacesInsertsRemovesAndAppends(t *testing.T) {
	path, version := patchFile(t, "one two three four")
	edits := []Edit{
		{Offset: 0, RemoveLen: 3, InsertLen: 5}, // replace
		{Offset: 4, InsertLen: 4},               // insert
		{Offset: 8, RemoveLen: 6},               // remove
		{Offset: 18, InsertLen: 6},              // append
	}
	after, err := send(NewPatchManager(), path, version, edits, "FIRST"+"and "+" five!")
	if err != nil {
		t.Fatal(err)
	}
	want := "FIRST and two four five!"
	check(t, path, want)
	if after.Path != path || after.Size != int64(len(want)) || after.Version != versionOf(t, path) {
		t.Fatalf("wrong answer: %+v", after)
	}
	if after.Version == version {
		t.Fatal("the version must be another one")
	}
	// The answer is enough to go on with.
	if _, err := send(NewPatchManager(), path, after.Version, []Edit{{Offset: 0, RemoveLen: 6}}, ""); err != nil {
		t.Fatal(err)
	}
	check(t, path, "and two four five!")
}

func TestPatch_RandomEditsGiveTheSameAsInMemory(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	for round := range 300 {
		old := make([]byte, random.Intn(200))
		random.Read(old)
		var edits []Edit
		var text, want []byte
		at := 0
		for at <= len(old) && len(edits) < 6 {
			from := at + random.Intn(len(old)-at+1)
			to := from + random.Intn(min(20, len(old)-from)+1)
			insert := make([]byte, random.Intn(20))
			random.Read(insert)
			edits = append(edits, Edit{int64(from), int64(to - from), int64(len(insert))})
			text = append(text, insert...)
			want = append(append(want, old[at:from]...), insert...)
			at = to
		}
		want = append(want, old[at:]...)
		path, version := patchFile(t, string(old))
		if _, err := send(NewPatchManager(), path, version, edits, string(text)); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		check(t, path, string(want))
	}
}

func TestPatch_RefusesWhenTheFileWasChanged(t *testing.T) {
	change := map[string]func(path string) error{
		"other content": func(path string) error { return os.WriteFile(path, []byte("longer than it was"), 0o644) },
		"same size": func(path string) error {
			if err := os.WriteFile(path, []byte("ABC"), 0o644); err != nil {
				return err
			}
			later := time.Now().Add(time.Second)
			return os.Chtimes(path, later, later)
		},
	}
	for name, change := range change {
		t.Run(name, func(t *testing.T) {
			edits := []Edit{{Offset: 0, RemoveLen: 1, InsertLen: 1}}

			path, version := patchFile(t, "abc")
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			now, _ := os.ReadFile(path)
			if _, err := NewPatchManager().Start("r", path, version, edits, anywhere); !errors.Is(err, ErrStale) {
				t.Fatalf("before the start: %v", err)
			}

			path, version = patchFile(t, "abc")
			m := NewPatchManager()
			if _, err := m.Start("r", path, version, edits, anywhere); err != nil {
				t.Fatal(err)
			}
			if err := m.WriteChunk("r", 0, []byte("x")); err != nil {
				t.Fatal(err)
			}
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Finish("r"); !errors.Is(err, ErrStale) {
				t.Fatalf("after the start: %v", err)
			}
			check(t, path, string(now))

			path, version = patchFile(t, "abc")
			m = NewPatchManager()
			m.beforeReplace = func() {
				if err := change(path); err != nil {
					t.Error(err)
				}
			}
			if _, err := send(m, path, version, edits, "x"); !errors.Is(err, ErrStale) {
				t.Fatalf("while it was copied: %v", err)
			}
			check(t, path, string(now))
		})
	}
}

func TestPatch_RefusesWhatDoesNotFitTheFile(t *testing.T) {
	path, version := patchFile(t, "0123456789")
	for name, edits := range map[string][]Edit{
		"nothing":              {},
		"before the start":     {{Offset: -1, RemoveLen: 1}},
		"after the end":        {{Offset: 11, InsertLen: 1}},
		"more than there is":   {{Offset: 5, RemoveLen: 6}},
		"far more":             {{Offset: 5, RemoveLen: 1<<63 - 1}},
		"less than nothing":    {{Offset: 5, RemoveLen: -1}},
		"inserts less":         {{Offset: 5, InsertLen: -1}},
		"overlapping":          {{Offset: 2, RemoveLen: 3}, {Offset: 4, RemoveLen: 1}},
		"in the wrong order":   {{Offset: 5, RemoveLen: 1}, {Offset: 1, RemoveLen: 1}},
		"inserts, then before": {{Offset: 5, InsertLen: 1}, {Offset: 4, InsertLen: 1}},
	} {
		if _, err := NewPatchManager().Start("r", path, version, edits, anywhere); !errors.Is(err, ErrInvalidPatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	tooMuch := []Edit{{Offset: 0, InsertLen: MaxPatchInsert}, {Offset: 1, InsertLen: 1}}
	if _, err := NewPatchManager().Start("r", path, version, tooMuch, anywhere); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("too much: %v", err)
	}
	if _, err := NewPatchManager().Start("r", path, "", []Edit{{InsertLen: 1}}, anywhere); !errors.Is(err, ErrInvalidPatch) {
		t.Errorf("no version: %v", err)
	}
	check(t, path, "0123456789")
}

func TestPatch_NoticesMissingText(t *testing.T) {
	path, version := patchFile(t, "abc")
	edits := []Edit{{Offset: 1, InsertLen: 4}}
	m := NewPatchManager()
	if _, err := m.Start("r", path, version, edits, anywhere); err != nil {
		t.Fatal(err)
	}
	if err := m.WriteChunk("r", 0, []byte("12")); err != nil {
		t.Fatal(err)
	}
	if err := m.WriteChunk("r", 3, []byte("4")); !errors.Is(err, ErrInvalidPatch) {
		t.Fatalf("a gap: %v", err)
	}
	if err := m.WriteChunk("r", 0, []byte("12")); !errors.Is(err, ErrInvalidPatch) {
		t.Fatalf("the same again: %v", err)
	}
	if err := m.WriteChunk("r", 2, []byte("345")); !errors.Is(err, ErrInvalidPatch) {
		t.Fatalf("too much: %v", err)
	}
	if _, err := m.Finish("r"); !errors.Is(err, ErrInvalidPatch) {
		t.Fatalf("too little: %v", err)
	}
	check(t, path, "abc")
	if _, err := m.Finish("r"); !errors.Is(err, ErrPatchNotFound) {
		t.Fatalf("it is gone then: %v", err)
	}
	if err := m.WriteChunk("r", 2, []byte("34")); !errors.Is(err, ErrPatchNotFound) {
		t.Fatalf("also for more text: %v", err)
	}
}

func TestPatch_IsDroppedWhenNothingMoreComes(t *testing.T) {
	path, version := patchFile(t, "abc")
	edits := []Edit{{Offset: 0, InsertLen: 2}}
	m := NewPatchManager()
	m.idleTimeout = 300 * time.Millisecond
	if _, err := m.Start("r", path, version, edits, anywhere); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start("r", path, version, edits, anywhere); !errors.Is(err, ErrPatchExists) {
		t.Fatalf("the same request twice: %v", err)
	}
	for i := 1; i < maxPatches; i++ {
		if _, err := m.Start(fmt.Sprint(i), path, version, edits, anywhere); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start("one more", path, version, edits, anywhere); !errors.Is(err, ErrPatchesBusy) {
		t.Fatalf("too many: %v", err)
	}
	m.Cancel("1")
	deadline := time.Now().Add(10 * time.Second)
	for {
		m.mu.Lock()
		left := len(m.patches)
		m.mu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d patches are still there", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := m.Finish("r"); !errors.Is(err, ErrPatchNotFound) {
		t.Fatal(err)
	}
	check(t, path, "abc")
}

func TestPatch_GoesOnAsLongAsTextComes(t *testing.T) {
	path, version := patchFile(t, "abc")
	m := NewPatchManager()
	m.idleTimeout = time.Second
	if _, err := m.Start("r", path, version, []Edit{{Offset: 0, InsertLen: 5}}, anywhere); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		time.Sleep(300 * time.Millisecond)
		if err := m.WriteChunk("r", int64(i), []byte{'1' + byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Finish("r"); err != nil {
		t.Fatal(err)
	}
	check(t, path, "12345abc")
}

func TestPatch_AsksForTheFileALinkLeadsTo(t *testing.T) {
	path, version := patchFile(t, "abc")
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	no := errors.New("not allowed")
	allowed := func(asked string) error {
		if asked == path {
			return no
		}
		return nil
	}
	edits := []Edit{{Offset: 3, InsertLen: 1}}
	if _, err := NewPatchManager().Start("r", link, version, edits, allowed); !errors.Is(err, no) {
		t.Fatalf("a link to a file that isn't allowed: %v", err)
	}
	after, err := send(NewPatchManager(), link, version, edits, "d")
	if err != nil {
		t.Fatal(err)
	}
	if after.Path != path {
		t.Fatalf("it changed %s", after.Path)
	}
	check(t, path, "abcd")
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link is none any more: %v %v", info, err)
	}
}

func TestPatch_RefusesWhatIsNoPlainFile(t *testing.T) {
	path, version := patchFile(t, "abc")
	edits := []Edit{{Offset: 0, InsertLen: 1}}
	start := func(path string) error {
		_, err := NewPatchManager().Start("r", path, version, edits, anywhere)
		return err
	}
	if err := start(filepath.Dir(path)); !errors.Is(err, ErrIsDirectory) {
		t.Errorf("a directory: %v", err)
	}
	if err := start(path + ".none"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
	if err := start("file.txt"); !errors.Is(err, ErrNotAbsolute) {
		t.Errorf("a relative path: %v", err)
	}
}

func TestPatch_LargeFile(t *testing.T) {
	line := strings.Repeat("0123456789abcde\n", 1<<16) // 1 MiB
	path, version := patchFile(t, strings.Repeat(line, 30))
	edits := []Edit{{Offset: 1, RemoveLen: 2, InsertLen: 3}, {Offset: 25 << 20, InsertLen: 4}}
	after, err := send(NewPatchManager(), path, version, edits, "xyzMORE")
	if err != nil {
		t.Fatal(err)
	}
	if after.Size != 30<<20+5 {
		t.Fatalf("%d bytes", after.Size)
	}
	want := "0xyz" + line[3:] + strings.Repeat(line, 24) + "MORE" + strings.Repeat(line, 5)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte(want)) {
		t.Fatal("the content is wrong")
	}
}

func TestErrorCode(t *testing.T) {
	for want, err := range map[string]error{
		"stale": ErrStale, "invalid": ErrInvalidPatch, "unsupported": ErrHardLinked, "is_dir": ErrIsDirectory,
		"permission": ErrHardDeny, "force_required": ErrDangerousPath, "not_found": os.ErrNotExist,
		"too_large": ErrFileTooLarge, "io": errors.New("something else"),
	} {
		if got := ErrorCode(fmt.Errorf("around it: %w", err)); got != want {
			t.Errorf("%v gives %q, want %q", err, got, want)
		}
	}
}

func TestReplace_PutsTheWholeContentInPlace(t *testing.T) {
	path, version := patchFile(t, "old content that is longer than the new one")
	saved, err := Replace(path, version, []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	check(t, path, "new")
	if saved.Path != path || saved.Size != 3 || saved.Version != versionOf(t, path) {
		t.Errorf("saved = %+v", saved)
	}
}

func TestReplace_RefusesWhenTheFileWasChanged(t *testing.T) {
	path, version := patchFile(t, "abc")
	if err := os.WriteFile(path, []byte("abcd"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Replace(path, version, []byte("new")); !errors.Is(err, ErrStale) {
		t.Fatalf("err = %v, want ErrStale", err)
	}
	check(t, path, "abcd")
}

func TestReplace_AsksForTheFileALinkLeadsTo(t *testing.T) {
	path, version := patchFile(t, "abc")
	link := filepath.Join(filepath.Dir(path), "link.txt")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Replace(link, version, []byte("new")); err != nil {
		t.Fatal(err)
	}
	check(t, path, "new")
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v %v", info, err)
	}
}
