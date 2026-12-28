package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/identity"
)

func TestDropAuthToken(t *testing.T) {
	for name, test := range map[string]struct{ before, after string }{
		"first":        {`{"authToken": "x", "b": 1}`, `{"b": 1}`},
		"middle":       {"{\n  \"a\": 1,\n  \"authToken\": \"x\",\n  \"unknown\": {\"z\": [1, 2.50], \"authToken\": \"kept\"}\n}\n", "{\n  \"a\": 1,\n  \"unknown\": {\"z\": [1, 2.50], \"authToken\": \"kept\"}\n}\n"},
		"last":         {"{\n\t\"a\": 1,\n\t\"authToken\": \"x\"\n}", "{\n\t\"a\": 1\n}"},
		"alone":        {`{"authToken":"x"}`, `{}`},
		"other case":   {`{"AuthToken":"x","a":12345678901234567890}`, `{"a":12345678901234567890}`},
		"odd text":     {`{"a":"},\"authToken\":\"no\"" , "authToken" : "q\"," , "c":null}`, `{"a":"},\"authToken\":\"no\"" , "c":null}`},
		"not a string": {`{"authToken":{"x":[1]},"a":1}`, `{"a":1}`},
		"none":         {"{ \"a\" : 1 }\n\n", "{ \"a\" : 1 }\n\n"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.json")
			if err := os.WriteFile(path, []byte(test.before), 0o640); err != nil {
				t.Fatal(err)
			}
			if err := DropAuthToken(path); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(path); string(got) != test.after {
				t.Errorf("got  %q\nwant %q", got, test.after)
			}
			if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
				t.Errorf("mode %v", info.Mode())
			}
			if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 1 {
				t.Errorf("files left over: %v", left)
			}
		})
	}
	broken := filepath.Join(t.TempDir(), "c.json")
	for _, text := range []string{`{"authToken":"x"`, `["authToken"]`, `{"authToken":"x"} more`, ``} {
		if err := os.WriteFile(broken, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := DropAuthToken(broken); err == nil {
			t.Errorf("no error for %q", text)
		}
		if got, _ := os.ReadFile(broken); string(got) != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

func TestDropAuthTokenThroughLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights there")
	}
	dir := t.TempDir()
	real, link := filepath.Join(dir, "real.json"), filepath.Join(dir, "link.json")
	if err := os.WriteFile(real, []byte(`{"authToken":"x","a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := DropAuthToken(link); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Lstat(link); info.Mode()&os.ModeSymlink == 0 {
		t.Error("the link is gone")
	}
	if got, _ := os.ReadFile(real); string(got) != `{"a":1}` {
		t.Errorf("got %q", got)
	}
}

func TestSetServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	read := func() string { raw, _ := os.ReadFile(path); return string(raw) }
	if err := SetServer(path, "box", "https://a.example"); err != nil {
		t.Fatal(err)
	}
	if want := "{\n  \"clientId\": \"box\",\n  \"serverUrl\": \"https://a.example\"\n}\n"; read() != want {
		t.Errorf("new file: %q", read())
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	for before, after := range map[string]string{
		`{"x":1,"serverUrl":"old","authToken":"s","CLIENTID":"old"}`: `{"x":1,"serverUrl":"https://b.example","CLIENTID":"n\u003c"}`,
		`{"mode": "reporting"}`: "{\n  \"clientId\": \"n\\u003c\",\n  \"serverUrl\": \"https://b.example\",\"mode\": \"reporting\"}",
	} {
		if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := SetServer(path, "n<", "https://b.example"); err != nil {
			t.Fatal(err)
		}
		if read() != after {
			t.Errorf("got  %q\nwant %q", read(), after)
		}
	}
}

func TestLoadIdentityAndMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent-config.json")
	load := func(text string) (*Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	fails := func(text, with string) {
		t.Helper()
		if _, err := load(text); err == nil || !strings.Contains(err.Error(), with) {
			t.Errorf("%s: got %v, want something with %q", text, err, with)
		}
	}
	const plain = `{"clientId":"box","serverUrl":"https://a.example"}`
	fails(plain, "compute-agent pair")
	fails(`{"clientId":"box","serverUrl":"https://a.example","authToken":"x","mode":"quiet"}`, "mode")

	id, err := identity.New("box", "https://a.example")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "identity.json")
	if err := id.Save(file, ""); err != nil {
		t.Fatal(err)
	}
	fails(plain, "compute-agent pair") // the key alone is no use
	id.Stage, id.ServerKey = identity.StageRegistered, id.Public()
	if err := id.Save(file, ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := load(plain)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Identity == nil || cfg.IdentityFile != file || cfg.Mode != ModeFull || cfg.Reporting() {
		t.Errorf("%+v", cfg)
	}
	fails(`{"clientId":"other","serverUrl":"https://a.example","authToken":"x"}`, "registered as")
	t.Setenv("AGENT_MODE", "reporting")
	if cfg, err := load(plain); err != nil || !cfg.Reporting() {
		t.Errorf("AGENT_MODE: %v", err)
	}
	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	fails(`{"clientId":"box","serverUrl":"https://a.example","authToken":"x"}`, "damaged")
	t.Setenv("AGENT_IDENTITY_FILE", filepath.Join(dir, "elsewhere.json"))
	if cfg, err := load(`{"clientId":"box","serverUrl":"https://a.example","authToken":"x"}`); err != nil || cfg.Identity != nil {
		t.Errorf("AGENT_IDENTITY_FILE: %v", err)
	}
}
