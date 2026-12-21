// Package cmdline reads a command line the way the agent runs it: as argv,
// never through a shell. The config loader checks admin.allowedCommands with
// it and pkg/admin runs commands with it, so both read an entry the same way.
package cmdline

import (
	"errors"
	"strings"
)

// Split splits a command line into argv tokens with basic support for
// single/double quotes and backslash escapes. It does not perform variable
// expansion or globbing.
func Split(s string) ([]string, error) {
	var (
		out      []string
		cur      strings.Builder
		inSingle bool
		inDouble bool
		escaped  bool
	)

	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}

	for _, ch := range s {
		if escaped {
			cur.WriteRune(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}

		if !inSingle && !inDouble {
			if ch == ' ' || ch == '\t' {
				flush()
				continue
			}
		}
		cur.WriteRune(ch)
	}

	if escaped {
		return nil, errors.New("dangling escape")
	}
	if inSingle || inDouble {
		return nil, errors.New("unclosed quote")
	}
	flush()

	return out, nil
}
