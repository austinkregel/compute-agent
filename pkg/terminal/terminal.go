// Package terminal opens login terminals that outlive the agent.
//
// Each terminal is held by a process of its own, the keeper: this same binary, started as
// `compute-agent keep-terminal`. The keeper runs the system's login program on a PTY, always
// reads what it prints, and remembers the latest of it. The agent only connects to the
// keeper. So a restart of the agent, its supervisor, Docker or the control plane, or a lost
// network, leaves the program running, and whoever opened it can come back to it and be
// sent what they missed.
//
// Keepers outlive an update of the agent, so an agent may meet keepers of older versions.
// What they say to each other (keeperMessage, agentMessage) may be added to, not changed.
package terminal

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Command is the argument that makes the agent's binary a keeper.
const Command = "keep-terminal"

// ErrGone is returned for a terminal that has ended, never was, or is someone else's.
var ErrGone = errors.New("the terminal has ended")

// Info describes a terminal.
type Info struct {
	Session string    `json:"session"`
	Owner   string    `json:"owner"`   // who opened it, as the control plane names them
	Account string    `json:"account"` // the account it logs in to
	Started time.Time `json:"started"`
}

// keeperMessage is what a keeper sends: Info once on connecting, Attached in answer to
// Attach, then output, and at last Ended. Offsets count the bytes printed since the start.
type keeperMessage struct {
	Info     *Info  `json:"info,omitempty"`
	Attached bool   `json:"attached,omitempty"` // output follows from Offset
	End      int64  `json:"end,omitempty"`      // with Attached: up to here it was printed before
	Output   []byte `json:"output,omitempty"`   // whole characters, up to Offset
	Offset   int64  `json:"offset,omitempty"`
	Ended    *ended `json:"ended,omitempty"`
}

type ended struct {
	Code   int    `json:"code"`
	Reason string `json:"reason"`
}

type agentMessage struct {
	// Attach asks for the output from this offset on.
	Attach *int64 `json:"attach,omitempty"`
	Input  []byte `json:"input,omitempty"`
	Cols   int    `json:"cols,omitempty"`
	Rows   int    `json:"rows,omitempty"`
	Close  bool   `json:"close,omitempty"`
}

// The session names the keeper's socket, so it must not be able to name another file.
var sessionRe = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (i Info) check() error {
	switch {
	case !sessionRe.MatchString(i.Session):
		return fmt.Errorf("invalid session %q", i.Session)
	case i.Owner == "":
		return errors.New("a terminal needs an owner")
	}
	return CheckAccount(i.Account)
}

// CheckAccount tells whether a name can be an account's. Whether there is such an account is
// for login to say.
func CheckAccount(name string) error {
	switch {
	case name == "":
		return errors.New("a terminal needs an account")
	// login must not take the name for an option.
	case strings.HasPrefix(name, "-"), !utf8.ValidString(name), strings.ContainsFunc(name, unicode.IsControl):
		return fmt.Errorf("invalid account %q", name)
	}
	return nil
}

// FindLogin returns the system's login program, or why there can be no login terminals.
func FindLogin(goos string, euid int, lookPath func(string) (string, error)) (string, error) {
	if goos != "linux" && goos != "darwin" {
		return "", fmt.Errorf("login terminals are not available on %s", goos)
	}
	// Apple's login is setuid root, so it has the rights it needs whoever starts it.
	if euid != 0 && goos != "darwin" {
		return "", errors.New("login terminals need the agent to run as root")
	}
	path, err := lookPath("login")
	if err != nil {
		return "", fmt.Errorf("login terminals need the system's login program: %w", err)
	}
	return path, nil
}
