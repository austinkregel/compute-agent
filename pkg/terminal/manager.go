package terminal

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// dialTimeout bounds everything asked of a keeper: it is on this machine, and quick.
const dialTimeout = 5 * time.Second

// Callbacks tell what happens in the terminals that are attached.
type Callbacks struct {
	// Attached says from which offset on output follows. When that isn't the offset asked
	// for, what lies between is forgotten. Output up to end was printed before: a client
	// must not act on it again, such as by answering what a program asked the terminal.
	Attached func(info Info, offset, end int64) error
	// Output passes on whole characters, and the offset after them. After an error nothing
	// more is sent: the terminal goes on, to be attached again from the last offset.
	Output func(session string, data []byte, offset int64) error
	Ended  func(session string, code int, reason string)
}

// Manager is the agent's side: it starts keepers and connects to them.
type Manager struct {
	dir          string
	callbacks    Callbacks
	findLogin    func() (string, error)
	passwordless []string

	mu       sync.Mutex
	attached map[string]*attachment
}

type attachment struct {
	conn   net.Conn
	sendMu sync.Mutex
}

// NewManager returns a manager for this machine's terminals. It opens the passwordless
// accounts without their password, as far as the agent has the rights to: see settle.
func NewManager(enabled bool, passwordless []string, callbacks Callbacks) *Manager {
	dir, accounts, settleErr := settle(runtime.GOOS, os.Geteuid(), passwordless, user.Current)
	m := newManager(dir, callbacks, func() (string, error) {
		if !enabled {
			return "", errors.New("login terminals disabled by config")
		}
		login, err := FindLogin(runtime.GOOS, os.Geteuid(), exec.LookPath)
		if err != nil {
			return "", err
		}
		return login, settleErr
	})
	m.passwordless = accounts
	return m
}

// maxSocketPath is the longest path a socket can have on macOS, where sun_path is 104 bytes
// with the zero at its end.
const maxSocketPath = 103

// settle returns where the sockets of the terminals are, and which accounts open without
// their password.
//
// As root that is the machine's run directory, which is emptied when the machine starts, as
// the keepers are, and the accounts the config names. Without root, which only works on
// macOS, it is a directory in the home of the agent's own account. login then lets nobody but
// that account in without a password. The agent's own shell already gives the same access.
func settle(goos string, euid int, configured []string, current func() (*user.User, error)) (string, []string, error) {
	if goos != "darwin" {
		return "/run/compute-agent/terminals", configured, nil
	}
	if euid == 0 {
		return "/var/run/compute-agent/terminals", configured, nil
	}
	own, err := current()
	if err != nil {
		return "", nil, fmt.Errorf("login terminals need to know the agent's own account: %w", err)
	}
	if err := CheckAccount(own.Username); err != nil {
		return "", nil, fmt.Errorf("the agent's own account: %w", err)
	}
	if !filepath.IsAbs(own.HomeDir) {
		return "", nil, fmt.Errorf("login terminals need a home directory for %s", own.Username)
	}
	dir := filepath.Join(own.HomeDir, ".compute-agent", "terminals")
	if n := len(socketPath(dir, strings.Repeat("0", 36))); n > maxSocketPath {
		return "", nil, fmt.Errorf("%s is too long a path for the sockets of login terminals", dir)
	}
	return dir, []string{own.Username}, nil
}

func newManager(dir string, callbacks Callbacks, findLogin func() (string, error)) *Manager {
	return &Manager{dir: dir, callbacks: callbacks, findLogin: findLogin, attached: map[string]*attachment{}}
}

// Available returns nil when this agent can open login terminals, or why it can't.
func (m *Manager) Available() error {
	_, err := m.findLogin()
	return err
}

// Passwordless tells whether an account is opened without its password.
func (m *Manager) Passwordless(account string) bool {
	return slices.Contains(m.passwordless, account)
}

// PasswordlessAccounts returns the accounts that are opened without their password.
func (m *Manager) PasswordlessAccounts() []string { return slices.Clone(m.passwordless) }

// Open starts a terminal on the system's login program and attaches to it. login asks for
// the password and opens the account's session. Only for the passwordless accounts does the
// agent vouch, with the option that getty uses to log in by itself.
func (m *Manager) Open(info Info) error {
	login, err := m.findLogin()
	if err != nil {
		return err
	}
	info.Started = time.Now().UTC()
	if err := info.check(); err != nil {
		return err
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	// The directory is what keeps other users away from the sockets.
	if err := os.Chmod(m.dir, 0o700); err != nil {
		return err
	}
	program := []string{login}
	if m.Passwordless(info.Account) {
		program = append(program, "-f")
	}
	if err := launch(spec{
		Info:    info,
		Socket:  socketPath(m.dir, info.Session),
		Program: append(program, "--", info.Account),
	}); err != nil {
		return err
	}
	return m.Attach(info.Session, info.Owner, 0)
}

// Attach connects to a terminal that is already there, and has its output sent from an
// offset on. It takes the place of an earlier attachment.
func (m *Manager) Attach(session, owner string, offset int64) error {
	conn, requests, info, err := m.connect(session)
	if err != nil {
		return err
	}
	if owner == "" || info.Owner != owner {
		conn.Close()
		return ErrGone // not a word about other people's terminals
	}
	a := &attachment{conn: conn}
	if err := a.send(agentMessage{Attach: &offset}); err != nil {
		conn.Close()
		return err
	}
	m.mu.Lock()
	if old := m.attached[session]; old != nil {
		old.conn.Close()
	}
	m.attached[session] = a
	m.mu.Unlock()
	go m.follow(info, a, requests)
	return nil
}

// connect dials a keeper and hears which terminal it holds.
func (m *Manager) connect(session string) (net.Conn, *json.Decoder, Info, error) {
	if !sessionRe.MatchString(session) {
		return nil, nil, Info{}, fmt.Errorf("invalid session %q", session)
	}
	path := socketPath(m.dir, session)
	conn, err := net.DialTimeout("unix", path, dialTimeout)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, Info{}, ErrGone
		}
		if isRefused(err) {
			_ = os.Remove(path) // its keeper was killed
			return nil, nil, Info{}, ErrGone
		}
		return nil, nil, Info{}, err
	}
	var first keeperMessage
	messages := json.NewDecoder(conn)
	_ = conn.SetReadDeadline(time.Now().Add(dialTimeout))
	if err := messages.Decode(&first); err != nil {
		conn.Close()
		if errors.Is(err, io.EOF) || isReset(err) {
			return nil, nil, Info{}, ErrGone // it was just ending
		}
		return nil, nil, Info{}, fmt.Errorf("the terminal does not answer: %w", err)
	}
	if first.Info == nil {
		conn.Close()
		return nil, nil, Info{}, errors.New("the terminal does not say which it is")
	}
	_ = conn.SetReadDeadline(time.Time{})
	return conn, messages, *first.Info, nil
}

func (m *Manager) follow(info Info, a *attachment, messages *json.Decoder) {
	defer m.drop(info.Session, a)
	for {
		var msg keeperMessage
		if messages.Decode(&msg) != nil {
			if m.current(info.Session, a) {
				m.callbacks.Ended(info.Session, -1, "the terminal was killed")
			}
			return
		}
		var err error
		switch {
		case msg.Attached:
			err = m.callbacks.Attached(info, msg.Offset, msg.End)
		case len(msg.Output) > 0:
			err = m.callbacks.Output(info.Session, msg.Output, msg.Offset)
		case msg.Ended != nil:
			// The keeper hangs up once nobody can attach any more. Until then the news would
			// be early: whoever acts on it could still find the terminal there.
			_ = a.conn.SetReadDeadline(time.Now().Add(dialTimeout))
			_, _ = io.Copy(io.Discard, a.conn)
			m.callbacks.Ended(info.Session, msg.Ended.Code, msg.Ended.Reason)
			return
		}
		if err != nil {
			return
		}
	}
}

// current tells whether a is still wanted: not detached, and not replaced.
func (m *Manager) current(session string, a *attachment) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.attached[session] == a
}

func (m *Manager) drop(session string, a *attachment) {
	m.mu.Lock()
	if m.attached[session] == a {
		delete(m.attached, session)
	}
	m.mu.Unlock()
	a.conn.Close()
}

func (a *attachment) send(msg agentMessage) error {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	_ = a.conn.SetWriteDeadline(time.Now().Add(dialTimeout))
	return json.NewEncoder(a.conn).Encode(msg)
}

func (m *Manager) send(session string, msg agentMessage) error {
	m.mu.Lock()
	a := m.attached[session]
	m.mu.Unlock()
	if a == nil {
		return errors.New("the terminal is not attached")
	}
	return a.send(msg)
}

// Attached tells whether a session is one of the attached terminals.
func (m *Manager) Attached(session string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.attached[session] != nil
}

func (m *Manager) Input(session, data string) error {
	if data == "" {
		return nil
	}
	return m.send(session, agentMessage{Input: []byte(data)})
}

func (m *Manager) Resize(session string, cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 0xffff || rows > 0xffff {
		return fmt.Errorf("invalid size %d×%d", cols, rows)
	}
	return m.send(session, agentMessage{Cols: cols, Rows: rows})
}

// Close ends a terminal and what runs in it.
func (m *Manager) Close(session string) error { return m.send(session, agentMessage{Close: true}) }

// Detach lets go of a terminal, which goes on.
func (m *Manager) Detach(session string) {
	m.mu.Lock()
	a := m.attached[session]
	m.mu.Unlock()
	if a != nil {
		m.drop(session, a)
	}
}

// DetachAll lets go of every terminal, for when there is nobody to pass output on to.
func (m *Manager) DetachAll() {
	m.mu.Lock()
	sessions := make([]string, 0, len(m.attached))
	for session := range m.attached {
		sessions = append(sessions, session)
	}
	m.mu.Unlock()
	for _, session := range sessions {
		m.Detach(session)
	}
}

// List returns one person's terminals, oldest first.
func (m *Manager) List(owner string) ([]Info, error) {
	entries, err := os.ReadDir(m.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Info
	for _, entry := range entries {
		session, ok := strings.CutSuffix(filepath.Base(entry.Name()), ".sock")
		if !ok {
			continue
		}
		conn, _, info, err := m.connect(session)
		if errors.Is(err, ErrGone) {
			continue
		}
		if err != nil {
			return nil, err
		}
		conn.Close()
		if owner != "" && info.Owner == owner {
			list = append(list, info)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Started.Before(list[j].Started) })
	return list, nil
}
