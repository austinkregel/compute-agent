package identity

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/deviceauth"
)

func TestSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if _, err := Load(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("none: %v", err)
	}
	id, err := New("box", "https://a.example")
	if err != nil {
		t.Fatal(err)
	}
	server, _, _ := ed25519.GenerateKey(nil)
	accepted, err := id.Accept(deviceauth.Registered{ServerKey: deviceauth.EncodeKey(server), Nonce: "n", State: "pending"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []*Identity{id, accepted} {
		if err := want.Save(path, ""); err != nil {
			t.Fatal(err)
		}
		got, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
	if id.CheckNumber() != "" || accepted.CheckNumber() != deviceauth.CheckNumber(id.Public(), server, "n") {
		t.Error("check number")
	}
	if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 1 {
		t.Errorf("files left over: %v", left)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", info.Mode())
		}
		for _, mode := range []os.FileMode{0o640, 0o604, 0o620} {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "read by others") {
				t.Errorf("mode %v: %v", mode, err)
			}
		}
	}
}

func TestLoadDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	id, _ := New("box", "https://a.example")
	id.Stage, id.ServerKey = StageRegistered, id.Public()
	if err := id.Save(path, ""); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	good := string(raw)
	for name, text := range map[string]string{
		"empty":         "",
		"cut short":     good[:len(good)/2],
		"another stage": strings.Replace(good, `"registered"`, `"done"`, 1),
		"no server key": strings.Replace(good, `"serverPublicKey"`, `"other"`, 1),
		"no key":        strings.Replace(good, `"privateKey"`, `"other"`, 1),
		"bad name":      strings.Replace(good, `"box"`, `"b x"`, 1),
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "damaged") {
			t.Errorf("%s: %v", name, err)
		}
		if err := id.Update(path); err == nil {
			t.Errorf("%s: it was written over", name)
		}
	}
}
