//go:build !windows

package terminal

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

const (
	// historySize is how much output a keeper is sure to remember.
	historySize = 1 << 20
	// chunkSize is the most output in one message.
	chunkSize = 16 << 10
	// hangupGrace is how long a program has to end after its terminal is closed.
	hangupGrace = 3 * time.Second
	// endedGrace is how long a keeper waits, after its program has ended, for someone to
	// come and see how.
	endedGrace = time.Hour
	// reopenPoll is how often to look whether a terminal has been opened again.
	reopenPoll = 20 * time.Millisecond
	// closeCheckMs is how often a wait for output looks whether the terminal was closed.
	closeCheckMs = 100
	// writeTimeout is how long an agent can take over one message before it counts as gone.
	writeTimeout = 10 * time.Second
)

// terminalType is what programs are told the terminal is. Clients draw one like xterm's.
const terminalType = "xterm-256color"

// spec is what a keeper is started with, on its standard input.
type spec struct {
	Info
	Socket  string   `json:"socket"`
	Program []string `json:"program"`
}

// Main is the keeper's process. It starts itself again in the background and returns when
// that one is ready, so that the agent never has a keeper for a child: it would leave the
// dead ones behind when it replaces itself with an update.
func Main(args []string) int {
	background := len(args) == 1 && args[0] == "--background"
	var err error
	switch {
	case background:
		err = keepInBackground()
	case len(args) == 0:
		err = startInBackground()
	default:
		err = fmt.Errorf("%s is for the agent's own use", Command)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func startInBackground() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ready, tell, err := os.Pipe()
	if err != nil {
		return err
	}
	defer ready.Close()
	cmd := exec.Command(self, Command, "--background")
	cmd.Dir = "/"
	cmd.Stdin = os.Stdin
	cmd.ExtraFiles = []*os.File{tell}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	tell.Close()
	if err != nil {
		return err
	}
	answer, err := io.ReadAll(ready)
	if err != nil {
		return err
	}
	if string(answer) != "ready" {
		return fmt.Errorf("the terminal did not start: %s", answer)
	}
	return nil
}

func keepInBackground() error {
	syscall.CloseOnExec(3) // or the login program would have it too, and hold it open
	tell := os.NewFile(3, "ready")
	k, err := newKeeper(os.Stdin)
	if err != nil {
		fmt.Fprint(tell, err)
		tell.Close()
		return err
	}
	fmt.Fprint(tell, "ready")
	tell.Close()
	k.run()
	return nil
}

type keeper struct {
	info     Info
	socket   string
	listener net.Listener
	ptmx     *os.File
	cmd      *exec.Cmd
	history  *history
	ended    chan struct{} // closed when the program has ended
	seen     chan struct{} // closed when an agent has been told so
	seenOnce sync.Once

	mu     sync.Mutex
	conn   net.Conn // the agent's connection; a new one replaces it
	reason string   // why the terminal was closed, if it was
}

func newKeeper(from io.Reader) (*keeper, error) {
	var s spec
	if err := json.NewDecoder(from).Decode(&s); err != nil {
		return nil, fmt.Errorf("read what to start: %w", err)
	}
	// Nothing the agent's service is told should end the keeper. Taking these signals and
	// not reading them does that; ignoring them would make the login program ignore them too.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGHUP, syscall.SIGPIPE, syscall.SIGINT)

	listener, err := net.Listen("unix", s.Socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(s.Socket, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	cmd := exec.Command(s.Program[0], s.Program[1:]...)
	cmd.Env = []string{"TERM=" + terminalType}
	for _, name := range []string{"PATH", "LANG", "LC_ALL"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	ptmx, err := pty.Start(cmd)
	if err != nil {
		listener.Close()
		return nil, err
	}
	return &keeper{
		info: s.Info, socket: s.Socket, listener: listener, ptmx: ptmx, cmd: cmd,
		history: newHistory(historySize), ended: make(chan struct{}), seen: make(chan struct{}),
	}, nil
}

func (k *keeper) run() {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		k.remember()
	}()
	go k.accept()

	stop := make(chan os.Signal, 1)
	stopped := make(chan struct{})
	signal.Notify(stop, syscall.SIGTERM)
	go func() {
		<-stop
		k.close("the machine is shutting down")
		close(stopped)
	}()

	err := k.cmd.Wait()
	close(k.ended)
	// What it printed last comes before the news that it ended. A program left in the
	// background can hold the terminal open, so don't wait for long.
	select {
	case <-drained:
	case <-time.After(hangupGrace):
	}
	k.ptmx.Close()

	e := ended{Code: k.cmd.ProcessState.ExitCode(), Reason: "exit"}
	k.mu.Lock()
	if k.reason != "" {
		e.Reason = k.reason
	} else if err != nil {
		e.Reason = err.Error()
	}
	k.mu.Unlock()
	k.history.finish(e)

	select {
	case <-k.seen:
	case <-stopped:
	case <-time.After(endedGrace):
	}
	k.listener.Close() // also removes the socket; does nothing if follow has done it
}

// close hangs up, so that the program can end in order, and login can close the account's
// session. Whatever stays is killed.
func (k *keeper) close(reason string) {
	k.mu.Lock()
	if k.reason == "" {
		k.reason = reason
	}
	k.mu.Unlock()
	k.ptmx.Close()
	select {
	case <-k.ended:
	case <-time.After(hangupGrace):
		_ = k.cmd.Process.Kill()
	}
}

// remember reads all the program prints, whether or not anyone is looking, so that it never
// has to wait. A PTY also reads as ended while nothing has it open, as happens for a moment
// when login takes the terminal over, so only the end of the program is the end.
func (k *keeper) remember() {
	buf := make([]byte, 32<<10)
	for {
		programEnded := false
		select {
		case <-k.ended:
			programEnded = true
		default:
		}
		n, err := k.read(buf)
		if n > 0 {
			k.history.write(buf[:n])
		}
		if err == nil {
			continue
		}
		if programEnded || errors.Is(err, os.ErrClosed) {
			return
		}
		select {
		case <-k.ended:
		case <-time.After(reopenPoll):
		}
	}
}

// read reads the PTY so that closing it ends the wait for output. creack/pty leaves its
// files in blocking mode, and a blocked Read keeps the descriptor open after Close: the
// program would not be hung up on until it next printed something.
func (k *keeper) read(p []byte) (int, error) {
	conn, err := k.ptmx.SyscallConn()
	if err != nil {
		return 0, err
	}
	for {
		var ready int
		var pollErr error
		if err := conn.Control(func(fd uintptr) {
			ready, pollErr = unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, closeCheckMs)
		}); err != nil {
			return 0, os.ErrClosed // the only way Control fails
		}
		if pollErr != nil && !errors.Is(pollErr, unix.EINTR) {
			return 0, pollErr
		}
		if ready > 0 {
			return k.ptmx.Read(p)
		}
	}
}

func (k *keeper) accept() {
	for {
		conn, err := k.listener.Accept()
		if err != nil {
			return
		}
		go k.serve(conn)
	}
}

// serve answers one agent.
func (k *keeper) serve(conn net.Conn) {
	gone := make(chan struct{})
	defer close(gone)
	defer conn.Close()
	send := newSender(conn)
	if send(keeperMessage{Info: &k.info}) != nil {
		return
	}
	attached := false
	requests := json.NewDecoder(conn)
	for {
		var m agentMessage
		if requests.Decode(&m) != nil {
			return
		}
		switch {
		case m.Attach != nil:
			if attached {
				return
			}
			attached = true
			k.mu.Lock()
			if k.conn != nil {
				k.conn.Close() // an agent that was restarted, or lost
			}
			k.conn = conn
			k.mu.Unlock()
			at, end := k.history.from(*m.Attach)
			if send(keeperMessage{Attached: true, Offset: at, End: end}) != nil {
				return
			}
			go func() {
				k.follow(at, send, gone)
				conn.Close()
			}()
		case len(m.Input) > 0:
			_, _ = k.ptmx.Write(m.Input)
		case m.Cols > 0 && m.Rows > 0:
			_ = pty.Setsize(k.ptmx, &pty.Winsize{Cols: uint16(m.Cols), Rows: uint16(m.Rows)})
		case m.Close:
			go k.close("closed")
		}
	}
}

// follow sends output from an offset on, as it comes, and then how it ended.
func (k *keeper) follow(at int64, send func(keeperMessage) error, gone <-chan struct{}) {
	for {
		out, wait, e, ok := k.history.read(at, chunkSize)
		switch {
		case !ok: // too slow: say where it goes on, as after attaching
			var end int64
			at, end = k.history.from(at)
			if send(keeperMessage{Attached: true, Offset: at, End: end}) != nil {
				return
			}
		case len(out) > 0:
			at += int64(len(out))
			if send(keeperMessage{Output: out, Offset: at}) != nil {
				return
			}
		case e != nil:
			if send(keeperMessage{Ended: e}) == nil {
				k.seenOnce.Do(func() {
					// Before hanging up, which tells the agent that nobody can attach any more.
					k.listener.Close()
					close(k.seen)
				})
			}
			return
		default:
			select {
			case <-wait:
			case <-gone:
				return
			}
		}
	}
}

func newSender(conn net.Conn) func(keeperMessage) error {
	var mu sync.Mutex
	encoder := json.NewEncoder(conn)
	return func(m keeperMessage) error {
		mu.Lock()
		defer mu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		return encoder.Encode(m)
	}
}

// separate returns what to put before a command to run it outside the agent's service.
// systemd ends a service's whole control group with it; a scope is a group of its own.
// Elsewhere the session that startInBackground makes is enough.
var separate = func(session string) []string {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil
	}
	return []string{"systemd-run", "--scope", "--quiet", "--collect", "--unit=compute-agent-terminal-" + session, "--"}
}

// launch starts a keeper, outside whatever the agent's service manager would stop together
// with the agent.
func launch(s spec) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	args := append(separate(s.Session), self, Command)
	input, err := json.Marshal(s)
	if err != nil {
		return err
	}
	in, feed, err := os.Pipe()
	if err != nil {
		return err
	}
	defer in.Close()
	// Smaller than a pipe holds, so this doesn't wait for a reader.
	_, err = feed.Write(input)
	feed.Close()
	if err != nil {
		return err
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = in
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("start the terminal: %w: %s", err, out)
	}
	return nil
}

func socketPath(dir, session string) string { return filepath.Join(dir, session+".sock") }

// isRefused tells that nobody listens on a socket any more.
func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

// isReset tells that the other side closed the connection before reading all of it.
func isReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}
