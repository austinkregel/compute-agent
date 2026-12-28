package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/deviceauth"
	"github.com/austinkregel/compute-agent/pkg/identity"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

type pairing struct {
	t      *testing.T
	dir    string
	config string
}

func newPairing(t *testing.T) pairing {
	dir := t.TempDir()
	return pairing{t, dir, filepath.Join(dir, "agent-config.json")}
}

func (p pairing) run(stdin string, args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	exit := runPair(append(args, "--config", p.config), strings.NewReader(stdin), &out, &errs)
	return exit, out.String(), errs.String()
}

func (p pairing) files() string {
	entries, err := os.ReadDir(p.dir)
	if err != nil {
		p.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return strings.Join(names, " ")
}

func TestPair(t *testing.T) {
	plane := testutil.NewControlPlane("")
	defer plane.Close()
	p := newPairing(t)
	exit, out, errs := p.run("", plane.URL+"/ws/agent", strings.ToLower(plane.Code()), "--name", "box", "--json")
	if exit != 0 {
		t.Fatalf("exit %d: %s", exit, errs)
	}
	id, err := identity.Load(filepath.Join(p.dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var said map[string]string
	if err := json.Unmarshal([]byte(out), &said); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if said["clientId"] != "box" || said["state"] != "pending" || said["checkNumber"] != id.CheckNumber() || len(said) != 3 {
		t.Errorf("said %v", said)
	}
	known := plane.Machine("box")
	if known == nil || !known.Key.Equal(id.Public()) ||
		deviceauth.CheckNumber(known.Key, id.ServerKey, known.Nonce) != id.CheckNumber() {
		t.Error("server and machine don't agree")
	}
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientID != "box" || cfg.ServerURL != plane.URL {
		t.Errorf("config: %q at %q", cfg.ClientID, cfg.ServerURL)
	}
	if got := p.files(); got != "agent-config.json identity.json state.json" {
		t.Errorf("files: %s", got)
	}

	// Again: refused before the code is used.
	before := p.read("identity.json")
	exit, out, errs = p.run("", plane.URL, plane.Code(), "--json")
	if exit != exitLocal || !strings.Contains(errs, "--replace") || !strings.Contains(out, `"error":"local"`) {
		t.Errorf("a second time: %d, %s%s", exit, out, errs)
	}
	// A replacement that the server refuses leaves the old identity.
	if exit, _, _ = p.run("", plane.URL, plane.Code(), "--replace"); exit != exitRefused {
		t.Errorf("a name that is taken: %d", exit)
	}
	if p.read("identity.json") != before {
		t.Error("the identity changed")
	}
	if exit, _, errs = p.run("", plane.URL, plane.Code(), "--replace", "--name", "box2"); exit != 0 {
		t.Errorf("replace: %d, %s", exit, errs)
	}
	if cfg, err := config.Load(p.config); err != nil || cfg.ClientID != "box2" || cfg.Identity.Key.Equal(id.Key) {
		t.Errorf("after the replacement: %v", err)
	}

	var shown, no bytes.Buffer
	if exit := runIdentity([]string{"--json", "--config", p.config}, &shown, &no); exit != 0 {
		t.Errorf("identity: %d, %s", exit, no.String())
	}
	id, _ = identity.Load(filepath.Join(p.dir, "identity.json"))
	want := `{"clientId":"box2","fingerprint":"` + deviceauth.Fingerprint(id.Public()) + `","checkNumber":"` + id.CheckNumber() + `","registered":true}` + "\n"
	if shown.String() != want {
		t.Errorf("identity: %s, want %s", shown.String(), want)
	}
}

func (p pairing) read(name string) string {
	raw, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil {
		p.t.Fatal(err)
	}
	return string(raw)
}

// A machine in the middle of its config: everything else stays, and the shared secret goes.
func TestPairKeepsConfig(t *testing.T) {
	plane := testutil.NewControlPlane("")
	defer plane.Close()
	p := newPairing(t)
	if err := os.WriteFile(p.config, []byte(`{"clientId": "box", "authToken": "s", "mode": "reporting", "new": [1]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	codeFile := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(codeFile, []byte(plane.Code()+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if exit, _, errs := p.run("", "--code-file", codeFile, plane.URL); exit != 0 {
		t.Fatalf("exit %d: %s", exit, errs)
	}
	if got := p.read("agent-config.json"); strings.Contains(got, "authToken") || !strings.HasSuffix(got, `"clientId": "box", "mode": "reporting", "new": [1]}`) {
		t.Errorf("config: %s", got)
	}
}

func TestPairCodeFromStdin(t *testing.T) {
	for _, args := range [][]string{{"--code-file", "-"}, nil} {
		plane := testutil.NewControlPlane("")
		defer plane.Close()
		p := newPairing(t)
		exit, out, errs := p.run(plane.Code()+"\n", append(args, plane.URL)...)
		if exit != 0 || !strings.Contains(out, "Check number") || !strings.Contains(out, "administrator") {
			t.Errorf("%v: %d, %s%s", args, exit, out, errs)
		}
		if (args == nil) != strings.Contains(errs, "Pairing code") {
			t.Errorf("%v: asked %q", args, errs)
		}
	}
}

func TestPairRefusals(t *testing.T) {
	answer := func(status int, header, body string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if name, value, ok := strings.Cut(header, ": "); ok {
				w.Header().Set(name, value)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	gone := answer(200, "", "")
	gone.Close()
	const code = "ABCDE-FGHJK"
	for name, test := range map[string]struct {
		args       []string
		exit       int
		kind, says string
	}{
		"bad code":       {[]string{answer(403, "", `{"error":"bad_code"}`).URL, code}, exitRefused, "bad_code", "10 minutes"},
		"bad request":    {[]string{answer(400, "", `{"error":"bad_request"}`).URL, code}, exitRefused, "bad_request", "clock"},
		"clock":          {[]string{answer(400, "Date: Mon, 01 Jan 2024 00:00:00 GMT", `{"error":"bad_request"}`).URL, code}, exitRefused, "bad_request", "off from the server's"},
		"name taken":     {[]string{answer(409, "", `{"error":"name_taken"}`).URL, code}, exitRefused, "name_taken", "still good"},
		"too often":      {[]string{answer(429, "Retry-After: 30", `{"error":"rate_limited"}`).URL, code}, exitRefused, "rate_limited", "30"},
		"no such page":   {[]string{answer(404, "", "nope").URL, code}, exitRefused, "http_404", "pairing"},
		"redirect":       {[]string{answer(302, "Location: http://elsewhere.example/", "").URL, code}, exitRefused, "http_302", "elsewhere"},
		"another server": {[]string{answer(200, "", "<html>").URL, code}, exitRefused, "bad_answer", ""},
		"proxy":          {[]string{answer(502, "", "").URL, code}, exitUnreachable, "unreachable", "502"},
		"gone":           {[]string{gone.URL, code}, exitUnreachable, "unreachable", "doesn't answer"},
		"no TLS":         {[]string{"http://192.0.2.1", code}, exitUsage, "usage", "https://"},
		"no server":      {nil, exitUsage, "usage", "which server"},
		"unknown flag":   {[]string{gone.URL, "--nonsense"}, exitUsage, "usage", "nonsense"},
		"not a code":     {[]string{gone.URL, "12"}, exitLocal, "local", "ten letters"},
		"bad name":       {[]string{gone.URL, code, "--name", "a b"}, exitLocal, "local", "--name"},
	} {
		p := newPairing(t)
		exit, out, errs := p.run("", append(test.args, "--json")...)
		var said struct{ Error, Message string }
		// A usage error can come before --json is seen.
		if err := json.Unmarshal([]byte(out), &said); err != nil && name != "unknown flag" {
			t.Errorf("%s: %v in %q", name, err, out)
		}
		if exit != test.exit || (name != "unknown flag" && said.Error != test.kind) || !strings.Contains(errs, test.says) {
			t.Errorf("%s: exit %d, %q, %s", name, exit, said.Error, errs)
		}
		if got := p.files(); got != "" {
			t.Errorf("%s: left behind %s", name, got)
		}
	}
}

func TestPairDamagedIdentity(t *testing.T) {
	plane := testutil.NewControlPlane("")
	defer plane.Close()
	p := newPairing(t)
	if err := os.WriteFile(filepath.Join(p.dir, "identity.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if exit, _, errs := p.run("", plane.URL, plane.Code()); exit != exitLocal || !strings.Contains(errs, "damaged") {
		t.Errorf("exit %d: %s", exit, errs)
	}
	if p.read("identity.json") != "{" {
		t.Error("it was replaced unasked")
	}
	if exit, _, errs := p.run("", plane.URL, plane.Code(), "--replace"); exit != 0 {
		t.Errorf("exit %d: %s", exit, errs)
	}
}

func TestServerURL(t *testing.T) {
	for text, want := range map[string]string{
		"control.example":                "https://control.example",
		"wss://control.example/ws/agent": "https://control.example",
		"https://control.example:8443/":  "https://control.example:8443",
		"ws://127.0.0.1:80":              "http://127.0.0.1:80",
		"http://[::1]:80":                "http://[::1]:80",
		"http://localhost":               "http://localhost",
		"http://localhost.example":       "",
		"ws://control.example":           "",
		"ftp://control.example":          "",
		"https://":                       "",
		"https://u:p@control.example":    "",
	} {
		got, err := serverURL(text)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", text, got, err)
		}
	}
}

func TestFitName(t *testing.T) {
	for host, want := range map[string]string{
		"box": "box", "box.lan": "box.lan", "My Laptop's": "My-Laptop-s", "käse": "k-se", "": "", "é": "",
		strings.Repeat("a", 200): strings.Repeat("a", 128),
	} {
		if got := fitName(host); got != want {
			t.Errorf("%q: %q", host, got)
		}
	}
}
