//go:build !windows

package terminal

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Two sessions, new for each test.
var one, two = newSession(), newSession()

func newSession() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// The test binary stands in for the agent's: it can be a keeper, and an agent that only
// opens a terminal and waits to be killed.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == Command {
		os.Exit(Main(os.Args[2:]))
	}
	if os.Getenv("COMPUTE_AGENT_TEST_SYSTEMD") == "" {
		separate = func(string) []string { return nil }
	} else {
		system := separate
		separate = func(session string) []string {
			args := system(session)
			return append([]string{args[0], "--user"}, args[1:]...)
		}
	}
	if dir := os.Getenv("TEST_AGENT_DIR"); dir != "" {
		agent := newManager(dir, Callbacks{
			Attached: func(Info, int64, int64) error { return nil },
			Output:   func(string, []byte, int64) error { return nil },
			Ended:    func(string, int, string) {},
		}, func() (string, error) { return filepath.Join(dir, "login"), nil })
		if err := agent.Open(ada(os.Getenv("TEST_AGENT_SESSION"))); err != nil {
			panic(err)
		}
		os.Stdout.WriteString("open\n")
		select {}
	}
	os.Exit(m.Run())
}

// screen collects what the agent passes on, the way a client keeps it.
type screen struct {
	mu     sync.Mutex
	text   string
	offset int64
	resets []int64 // the offsets it was told output goes on from
	end    int64   // how far that was printed before
	ended  chan string
}

func (s *screen) callbacks() Callbacks {
	return Callbacks{
		Attached: func(_ Info, offset, end int64) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.resets = append(s.resets, offset)
			s.offset, s.end = offset, end
			return nil
		},
		Output: func(_ string, data []byte, offset int64) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.text += string(data)
			s.offset = offset
			return nil
		},
		Ended: func(_ string, _ int, reason string) { s.ended <- reason },
	}
}

func (s *screen) at() (string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text, s.offset
}

func (s *screen) waitFor(t *testing.T, want string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if text, _ := s.at(); strings.Contains(text, want) {
			return
		}
	}
	text, _ := s.at()
	t.Fatalf("never showed %q, only %q", want, text[max(0, len(text)-400):])
}

func (s *screen) waitEnded(t *testing.T) string {
	t.Helper()
	select {
	case reason := <-s.ended:
		return reason
	case <-time.After(10 * time.Second):
		text, _ := s.at()
		t.Fatalf("did not end; showed %q", text[max(0, len(text)-400):])
		return ""
	}
}

// newAgent returns a manager whose login program is a script, given "--" and the account.
func newAgent(t *testing.T, script string) (*Manager, *screen) {
	t.Helper()
	one, two = newSession(), newSession()
	// Socket paths are short, and t.TempDir's can be too long for them on a Mac.
	dir, err := os.MkdirTemp("", "ca")
	if err != nil {
		t.Fatal(err)
	}
	login := filepath.Join(dir, "login")
	if err := os.WriteFile(login, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m, s := sameMachine(dir)
	t.Cleanup(func() {
		m.DetachAll()
		for _, owner := range []string{"ada", "grace"} {
			list, err := m.List(owner)
			if err != nil {
				t.Error(err)
			}
			for _, info := range list {
				if m.Attach(info.Session, owner, 0) == nil {
					_ = m.Close(info.Session)
				}
			}
		}
		for range 500 {
			if left, _ := filepath.Glob(filepath.Join(dir, "*.sock")); len(left) == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, "*.sock")); len(left) > 0 {
			t.Errorf("keepers left behind: %v", left)
		}
		os.RemoveAll(dir)
	})
	return m, s
}

// sameMachine is an agent that finds the terminals of an earlier one.
func sameMachine(dir string) (*Manager, *screen) {
	s := &screen{ended: make(chan string, 4)}
	return newManager(dir, s.callbacks(), func() (string, error) { return filepath.Join(dir, "login"), nil }), s
}

func ada(session string) Info { return Info{Session: session, Owner: "ada", Account: "ada"} }

func TestOpen_RunsLoginForTheAccount(t *testing.T) {
	t.Setenv("SECRET", "from the agent")
	m, s := newAgent(t, `echo "args=$# $1 $2 TERM=$TERM SECRET=$SECRET"; stty size; printf 'Password: '; read p; stty size; echo "got $p"`)
	if err := m.Open(ada(one)); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "args=2 -- ada TERM=xterm-256color SECRET=\r\n")
	s.waitFor(t, "Password: ")
	if err := m.Resize(one, 132, 43); err != nil {
		t.Fatal(err)
	}
	if err := m.Input(one, "open sésame\r"); err != nil {
		t.Fatal(err)
	}
	if reason := s.waitEnded(t); reason != "exit" {
		t.Errorf("reason = %q", reason)
	}
	s.waitFor(t, "43 132\r\ngot open sésame\r\n")
	if err := m.Attach(one, "ada", 0); !errors.Is(err, ErrGone) {
		t.Errorf("after the end: %v", err)
	}
}

// Only for the accounts that are named does login not ask.
func TestOpen_Passwordless(t *testing.T) {
	for account, want := range map[string]string{
		"root":  "args=3 -f -- root\r\n",
		"ada":   "args=2 -- ada\r\n",
		"Root":  "args=2 -- Root\r\n",
		"root ": "args=2 -- root \r\n",
	} {
		t.Run(account, func(t *testing.T) {
			m, s := newAgent(t, `echo "args=$# $*"`)
			m.passwordless = []string{"root"}
			if err := m.Open(Info{Session: one, Owner: "ada", Account: account}); err != nil {
				t.Fatal(err)
			}
			s.waitEnded(t)
			if text, _ := s.at(); text != want {
				t.Errorf("got %q, want %q", text, want)
			}
		})
	}
}

func TestOpen_Refuses(t *testing.T) {
	for name, info := range map[string]Info{
		"no account":          {Session: one, Owner: "ada"},
		"an option":           {Session: one, Owner: "ada", Account: "-froot"},
		"a control character": {Session: one, Owner: "ada", Account: "ada\x1b[2J"},
		"not UTF-8":           {Session: one, Owner: "ada", Account: "ad\xff"},
		"nobody's":            {Session: one, Account: "ada"},
		"another file":        {Session: "../../etc/passwd", Owner: "ada", Account: "ada"},
	} {
		t.Run(name, func(t *testing.T) {
			m, _ := newAgent(t, "echo started")
			if err := m.Open(info); err == nil {
				t.Fatal("it started")
			}
		})
	}
	t.Run("no login here", func(t *testing.T) {
		m, _ := newAgent(t, "echo started")
		m.findLogin = func() (string, error) { return "", errors.New("not root") }
		if err := m.Open(ada(one)); err == nil || err.Error() != "not root" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a login that can't run", func(t *testing.T) {
		m, _ := newAgent(t, "echo started")
		m.findLogin = func() (string, error) { return "/nonexistent/login", nil }
		if err := m.Open(ada(one)); err == nil || !strings.Contains(err.Error(), "no such file") {
			t.Fatalf("got %v", err)
		}
	})
}

// Work goes on while nobody is connected, and the next one to attach misses nothing.
func TestTerminal_GoesOnWithoutAnyone(t *testing.T) {
	m, s := newAgent(t, `echo begin; read x; for i in $(seq 1 20000); do echo "line $i é"; done; echo done; read x; echo "bye $x"`)
	if err := m.Open(ada(one)); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "begin")
	if err := m.Input(one, "\r"); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "line 10 ")
	m.DetachAll()
	time.Sleep(time.Second) // far more than the PTY holds is printed meanwhile
	if err := m.Input(one, "lost"); err == nil {
		t.Error("input was taken without a connection")
	}
	_, at := s.at()
	if err := m.Attach(one, "ada", at); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "done\r\n")
	if err := m.Input(one, "ada\r"); err != nil {
		t.Fatal(err)
	}
	s.waitEnded(t)

	text, _ := s.at()
	if len(s.resets) != 2 || s.resets[1] != at {
		t.Errorf("went on from %v, want %d", s.resets, at)
	}
	// All that was printed before attaching counts as old, and the answer after it doesn't.
	if old := text[:s.end]; !strings.Contains(old, "done") || strings.Contains(old, "bye") {
		t.Errorf("old up to %d, of %d", s.end, len(text))
	}
	last := -1
	for i := range 20000 {
		line := "line " + strconv.Itoa(i+1) + " é\r\n"
		at := strings.Index(text[max(last, 0):], line)
		if at < 0 {
			t.Fatalf("%q is missing", line)
		}
		last = max(last, 0) + at
	}
	if strings.Count(text, "line ") != 20000 {
		t.Errorf("%d lines, want 20000 once each", strings.Count(text, "line "))
	}
}

// The agent is killed with its whole process group, as supervisord does.
func TestTerminal_OutlivesTheAgent(t *testing.T) {
	m, s := newAgent(t, `echo begin; i=0; while [ $i -lt 1000 ]; do i=$((i+1)); echo "line $i"; sleep 0.05; done`)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agent := exec.Command(self)
	agent.Env = append(os.Environ(), "TEST_AGENT_DIR="+m.dir, "TEST_AGENT_SESSION="+one)
	agent.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := agent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Read(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(-agent.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = agent.Wait()

	list, err := m.List("ada")
	if err != nil || len(list) != 1 || list[0].Session != one || list[0].Account != "ada" || list[0].Started.IsZero() {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := m.Attach(one, "ada", 0); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "begin")
	text, _ := s.at()
	s.waitFor(t, "line "+strconv.Itoa(strings.Count(text, "line ")+10)+"\r\n") // and it still runs
}

func TestTerminal_IsOnlyItsOwners(t *testing.T) {
	m, s := newAgent(t, `echo hello; read x`)
	if err := m.Open(ada(one)); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "hello")
	if err := m.Open(Info{Session: two, Owner: "grace", Account: "ada"}); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"grace", "", "system"} {
		if err := m.Attach(one, owner, 0); !errors.Is(err, ErrGone) {
			t.Errorf("%q: %v", owner, err)
		}
	}
	if list, err := m.List("grace"); err != nil || len(list) != 1 || list[0].Session != two {
		t.Errorf("grace's list = %+v, %v", list, err)
	}
	if list, err := m.List(""); err != nil || len(list) != 0 {
		t.Errorf("nobody's list = %+v, %v", list, err)
	}
	if !m.Attached(one) {
		t.Error("a refused attachment took the owner's away")
	}
}

func TestAttach_TakesTheLastOnesPlace(t *testing.T) {
	m, first := newAgent(t, `echo hello; read x; echo "got $x"; read x`)
	if err := m.Open(ada(one)); err != nil {
		t.Fatal(err)
	}
	first.waitFor(t, "hello")
	other, second := sameMachine(m.dir)
	if err := other.Attach(one, "ada", 0); err != nil {
		t.Fatal(err)
	}
	second.waitFor(t, "hello")
	if err := other.Input(one, "that\r"); err != nil {
		t.Fatal(err)
	}
	second.waitFor(t, "got that")
	if text, _ := first.at(); strings.Contains(text, "got") {
		t.Error("the first one still gets output")
	}
	other.DetachAll()
}

// login lets go of the terminal and opens it again to take it over. Reads fail meanwhile,
// which must not be taken for the end.
func TestTerminal_SurvivesBeingReopened(t *testing.T) {
	m, s := newAgent(t, `T=$(tty); echo before; exec </dev/null >/dev/null 2>&1; sleep 0.3; exec <"$T" >"$T" 2>&1; echo after; read x; echo "read $x"`)
	if err := m.Open(ada(one)); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "after")
	if err := m.Input(one, "hello\r"); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "read hello")
	s.waitEnded(t)
}

// Closing hangs up first, so a program can put things in order; one that won't go is killed.
func TestClose(t *testing.T) {
	t.Run("in order", func(t *testing.T) {
		m, s := newAgent(t, `trap 'echo bye >"$(dirname "$0")/goodbye"; exit' HUP; echo ready; while :; do sleep 0.05; done`)
		if err := m.Open(ada(one)); err != nil {
			t.Fatal(err)
		}
		s.waitFor(t, "ready")
		if err := m.Close(one); err != nil {
			t.Fatal(err)
		}
		if reason := s.waitEnded(t); reason != "closed" {
			t.Errorf("reason = %q", reason)
		}
		if _, err := os.Stat(filepath.Join(m.dir, "goodbye")); err != nil {
			t.Error("it could not end in order")
		}
	})
	t.Run("by force", func(t *testing.T) {
		m, s := newAgent(t, `trap '' HUP; echo ready; exec sleep 60`)
		if err := m.Open(ada(one)); err != nil {
			t.Fatal(err)
		}
		s.waitFor(t, "ready")
		if err := m.Close(one); err != nil {
			t.Fatal(err)
		}
		s.waitEnded(t)
	})
}

// At shutdown everything is asked to end, also a keeper that only waits to be asked how.
func TestKeeper_EndsWhenTold(t *testing.T) {
	for name, script := range map[string]string{
		"while it runs": `echo "keeper $(ps -o ppid= -p $$)"; read x`,
		"afterwards":    `echo "keeper $(ps -o ppid= -p $$)"; sleep 0.3`,
	} {
		t.Run(name, func(t *testing.T) {
			m, s := newAgent(t, script)
			if err := m.Open(ada(one)); err != nil {
				t.Fatal(err)
			}
			s.waitFor(t, "\r\n")
			text, _ := s.at()
			m.DetachAll()
			time.Sleep(600 * time.Millisecond)
			if err := syscall.Kill(number(text), syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			for range 100 {
				if _, err := os.Stat(socketPath(m.dir, one)); err != nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Error("it stayed")
		})
	}
}

// number returns the number in a text.
func number(text string) int {
	n := 0
	for _, c := range text {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		}
	}
	return n
}

func TestTerminal_EndsWithItsShell(t *testing.T) {
	m, s := newAgent(t, `(trap '' HUP; exec sleep 8) & echo started`)
	if err := m.Open(ada(two)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	s.waitEnded(t)
	if took := time.Since(start); took > 6*time.Second {
		t.Errorf("took %v", took)
	}
	s.waitFor(t, "started")
}

func TestTerminal_TellsWhenItsKeeperWasKilled(t *testing.T) {
	m, s := newAgent(t, `echo "keeper $(ps -o ppid= -p $$)"; read x`)
	if err := m.Open(ada(one)); err != nil {
		t.Fatal(err)
	}
	s.waitFor(t, "\r\n")
	text, _ := s.at()
	if err := syscall.Kill(number(text), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if reason := s.waitEnded(t); reason != "the terminal was killed" {
		t.Errorf("reason = %q", reason)
	}
	if list, err := m.List("ada"); err != nil || len(list) != 0 {
		t.Errorf("list = %v, %v", list, err)
	}
}

func TestFindLogin(t *testing.T) {
	found := func(string) (string, error) { return "/bin/login", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	for _, tt := range []struct {
		goos string
		euid int
		look func(string) (string, error)
		want string // part of the error; empty when there is none
	}{
		{"linux", 0, found, ""},
		{"darwin", 0, found, ""},
		{"linux", 1000, found, "run as root"},
		{"darwin", 501, found, ""},
		{"darwin", 501, missing, "not found"},
		{"linux", 0, missing, "not found"},
		{"windows", 0, found, "not available on windows"},
		{"android", 0, found, "not available on android"},
	} {
		path, err := FindLogin(tt.goos, tt.euid, tt.look)
		if tt.want == "" && (err != nil || path != "/bin/login") || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s as %d: %q, %v", tt.goos, tt.euid, path, err)
		}
	}
}

func TestSettle(t *testing.T) {
	account := func(name, home string) func() (*user.User, error) {
		return func() (*user.User, error) { return &user.User{Username: name, HomeDir: home}, nil }
	}
	never := func() (*user.User, error) {
		t.Error("asked for the account")
		return nil, errors.New("asked")
	}
	unknown := func() (*user.User, error) { return nil, errors.New("no such user") }
	for name, tt := range map[string]struct {
		goos     string
		euid     int
		current  func() (*user.User, error)
		dir      string
		accounts []string
		want     string // part of the error; empty when there is none
	}{
		"linux as root":       {"linux", 0, never, "/run/compute-agent/terminals", []string{"root"}, ""},
		"macOS as root":       {"darwin", 0, never, "/var/run/compute-agent/terminals", []string{"root"}, ""},
		"macOS as an account": {"darwin", 501, account("ada", "/Users/ada"), "/Users/ada/.compute-agent/terminals", []string{"ada"}, ""},
		"no account":          {"darwin", 501, unknown, "", nil, "no such user"},
		"no home":             {"darwin", 501, account("ada", ""), "", nil, "home directory"},
		"an option":           {"darwin", 501, account("-f", "/Users/ada"), "", nil, "own account"},
		"a long home":         {"darwin", 501, account("ada", "/Users/"+strings.Repeat("a", 60)), "", nil, "too long"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, accounts, err := settle(tt.goos, tt.euid, []string{"root"}, tt.current)
			if dir != tt.dir || !slices.Equal(accounts, tt.accounts) {
				t.Errorf("got %q, %q", dir, accounts)
			}
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}
