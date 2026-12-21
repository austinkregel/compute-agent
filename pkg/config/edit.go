package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"

	"github.com/austinkregel/compute-agent/pkg/fileops"
)

// member is one name and value of the config file's object, as places in the text.
type member struct {
	name                            string
	nameStart, valueStart, valueEnd int
}

// members finds them without changing anything about how the file is written.
func members(raw []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	open, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if open != json.Delim('{') {
		return nil, errors.New("it is not a JSON object")
	}
	skip := func(at int, what string) int {
		for at < len(raw) && strings.IndexByte(what, raw[at]) >= 0 {
			at++
		}
		return at
	}
	var out []member
	end := int(dec.InputOffset())
	for dec.More() {
		m := member{nameStart: skip(end, " \t\r\n,")}
		name, err := dec.Token()
		if err != nil {
			return nil, err
		}
		m.name = name.(string)
		m.valueStart = skip(int(dec.InputOffset()), " \t\r\n:")
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		m.valueEnd = int(dec.InputOffset())
		end = m.valueEnd
		out = append(out, m)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("something follows the JSON object")
	}
	return out, nil
}

// withoutMember takes a member out of the text and leaves the rest as it is written. Names match
// as they do when the config is read, in any case.
func withoutMember(raw []byte, name string) ([]byte, error) {
	for {
		all, err := members(raw)
		if err != nil {
			return nil, err
		}
		found := -1
		for i, m := range all {
			if strings.EqualFold(m.name, name) {
				found = i
				break
			}
		}
		if found < 0 {
			return raw, nil
		}
		// With the comma after it, or for the last one, the comma before it.
		from, to := all[found].nameStart, all[found].valueEnd
		if found+1 < len(all) {
			to = all[found+1].nameStart
		} else if found > 0 {
			from = all[found-1].valueEnd
		}
		raw = append(bytes.Clone(raw[:from]), raw[to:]...)
	}
}

// withMember sets a member's value, or adds it in front of the others.
func withMember(raw []byte, name, value string) ([]byte, error) {
	quoted, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	all, err := members(raw)
	if err != nil {
		return nil, err
	}
	found := false
	for i := len(all) - 1; i >= 0; i-- {
		if m := all[i]; strings.EqualFold(m.name, name) {
			raw = append(append(bytes.Clone(raw[:m.valueStart]), quoted...), raw[m.valueEnd:]...)
			found = true
		}
	}
	if found {
		return raw, nil
	}
	open := bytes.IndexByte(raw, '{') + 1
	added := fmt.Sprintf("\n  %q: %s", name, quoted)
	if len(all) > 0 {
		added += ","
	} else {
		added += "\n"
	}
	return append(append(bytes.Clone(raw[:open]), added...), raw[open:]...), nil
}

// onlyChanged makes sure that an edit touched nothing but the named members.
func onlyChanged(before, after []byte, names ...string) error {
	read := func(raw []byte) (map[string]any, error) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var all map[string]any
		if err := dec.Decode(&all); err != nil {
			return nil, err
		}
		for key := range all {
			for _, name := range names {
				if strings.EqualFold(key, name) {
					delete(all, key)
				}
			}
		}
		return all, nil
	}
	was, err := read(before)
	if err != nil {
		return err
	}
	is, err := read(after)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(was, is) {
		return errors.New("the change would have touched other settings")
	}
	return nil
}

// DropAuthToken takes the shared secret out of a config file. Everything else in it stays as it
// is written, and so do the file's mode and owner. A file without the secret is left alone.
func DropAuthToken(path string) error {
	raw, version, err := readVersion(path)
	if err != nil {
		return err
	}
	edited, err := withoutMember(raw, "authToken")
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	if bytes.Equal(raw, edited) {
		return nil
	}
	if err := onlyChanged(raw, edited, "authToken"); err != nil {
		return err
	}
	return rewrite(path, version, edited)
}

// SetServer writes to a config file which machine this is and which server it reports to, and
// takes the shared secret out, for a machine that was paired. It creates a file that isn't there.
func SetServer(path, clientID, serverURL string) error {
	raw, version, err := readVersion(path)
	if errors.Is(err, os.ErrNotExist) {
		fresh, err := json.MarshalIndent(struct {
			ClientID  string `json:"clientId"`
			ServerURL string `json:"serverUrl"`
		}{clientID, serverURL}, "", "  ")
		if err != nil {
			return err
		}
		return fileops.WritePrivate(path, append(fresh, '\n'), "")
	}
	if err != nil {
		return err
	}
	edited, err := withoutMember(raw, "authToken")
	if err == nil {
		edited, err = withMember(edited, "serverUrl", serverURL)
	}
	if err == nil {
		edited, err = withMember(edited, "clientId", clientID)
	}
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	if bytes.Equal(raw, edited) {
		return nil
	}
	if err := onlyChanged(raw, edited, "authToken", "serverUrl", "clientId"); err != nil {
		return err
	}
	return rewrite(path, version, edited)
}
