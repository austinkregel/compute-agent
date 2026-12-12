package terminal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// spec is what a keeper is started with.
type spec struct {
	Info
	Socket  string
	Program []string
}

var errNoKeeper = errors.New("login terminals are not available on windows")

// Main is the keeper's process.
func Main([]string) int {
	fmt.Fprintln(os.Stderr, errNoKeeper)
	return 1
}

func launch(spec) error { return errNoKeeper }

func socketPath(dir, session string) string { return filepath.Join(dir, session+".sock") }

func isRefused(error) bool { return false }
func isReset(error) bool   { return false }
