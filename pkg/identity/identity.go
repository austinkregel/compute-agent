// Package identity keeps what a machine proves itself with: its private key, and the key of the
// control plane it is registered with. docs/DEVICE-IDENTITY.md describes the protocol, and
// pkg/deviceauth makes the signatures.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/austinkregel/compute-agent/pkg/deviceauth"
	"github.com/austinkregel/compute-agent/pkg/fileops"
)

// FileName is what the identity is called, in the config file's folder unless configured.
const FileName = "identity.json"

// maxFileSize is far more than an identity takes.
const maxFileSize = 64 << 10

// Stage is how far a machine is with getting registered.
type Stage string

const (
	// StageNew: it has a key that no server knows yet.
	StageNew Stage = "new"
	// StageOffered: the server gave its key over a connection made with the shared secret, and
	// may have registered this machine. The answer to that never came, or not yet.
	StageOffered Stage = "offered"
	// StageRegistered: the server has this machine's key. The shared secret isn't used any more.
	StageRegistered Stage = "registered"
)

// Identity is a machine's own.
type Identity struct {
	Name      string
	ServerURL string // where it was registered; the server's key is what proves the server
	Key       ed25519.PrivateKey
	Stage     Stage
	ServerKey ed25519.PublicKey // not in StageNew
	// OfferNonce is the server's, from the offer that was answered last.
	OfferNonce string
	// CheckNonce gives the check number. It is empty when the server's answer was lost.
	CheckNonce string
}

// file is how it is stored.
type file struct {
	Name       string `json:"clientId"`
	ServerURL  string `json:"serverUrl"`
	Stage      Stage  `json:"stage"`
	Key        string `json:"privateKey"` // the seed, in base64
	ServerKey  string `json:"serverPublicKey,omitempty"`
	OfferNonce string `json:"offerNonce,omitempty"`
	CheckNonce string `json:"checkNonce,omitempty"`
}

// New makes a machine's key.
func New(name, serverURL string) (*Identity, error) {
	if err := deviceauth.CheckName(name); err != nil {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("make a key: %w", err)
	}
	return &Identity{Name: name, ServerURL: serverURL, Key: key, Stage: StageNew}, nil
}

// Public is the half that the server knows.
func (i *Identity) Public() ed25519.PublicKey { return i.Key.Public().(ed25519.PublicKey) }

// CheckNumber is what an administrator compares, or "" when it isn't known.
func (i *Identity) CheckNumber() string {
	if i.CheckNonce == "" || len(i.ServerKey) == 0 {
		return ""
	}
	return deviceauth.CheckNumber(i.Public(), i.ServerKey, i.CheckNonce)
}

// Accept is the identity after the server's answer to the registration.
func (i *Identity) Accept(answer deviceauth.Registered) (*Identity, error) {
	server, err := deviceauth.DecodeKey(answer.ServerKey)
	if err != nil {
		return nil, fmt.Errorf("the server's key: %w", err)
	}
	if answer.Nonce == "" {
		return nil, errors.New("the server's answer has no nonce")
	}
	next := *i
	next.ServerKey, next.CheckNonce, next.Stage, next.OfferNonce = server, answer.Nonce, StageRegistered, ""
	return &next, nil
}

// Load reads an identity. The error is os.ErrNotExist only when there is none at all. Any other
// one means that there is an identity that can't be used, and nothing may take its place unasked.
func Load(path string) (*Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read the machine's identity: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read the machine's identity: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("the machine's identity %s is not a file", path)
	}
	// Windows has no such permissions: there the folder's access list decides.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("the machine's identity %s can be read by others (mode %04o): somebody may have copied its private key. Pair again with --replace, or if you are sure nobody did, set its mode to 0600", path, info.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read the machine's identity: %w", err)
	}
	id, err := parse(raw)
	if err != nil {
		return nil, fmt.Errorf("the machine's identity %s is damaged: %w. Restore it, or pair again with --replace", path, err)
	}
	return id, nil
}

func parse(raw []byte) (*Identity, error) {
	if len(raw) > maxFileSize {
		return nil, errors.New("it is too large")
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(f.Key)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("its private key is missing or cut short")
	}
	id := &Identity{Name: f.Name, ServerURL: f.ServerURL, Key: ed25519.NewKeyFromSeed(seed),
		Stage: f.Stage, OfferNonce: f.OfferNonce, CheckNonce: f.CheckNonce}
	if err := deviceauth.CheckName(f.Name); err != nil {
		return nil, err
	}
	switch f.Stage {
	case StageNew:
	case StageOffered, StageRegistered:
		if id.ServerKey, err = deviceauth.DecodeKey(f.ServerKey); err != nil {
			return nil, fmt.Errorf("the server's key: %w", err)
		}
	default:
		return nil, fmt.Errorf("unknown stage %q", f.Stage)
	}
	return id, nil
}

// Save stores an identity, in one go and readable by its owner only. When root does this, the
// file belongs to whoever has the file that like names (see fileops.WritePrivate).
func (i *Identity) Save(path, like string) error {
	f := file{Name: i.Name, ServerURL: i.ServerURL, Stage: i.Stage, Key: base64.StdEncoding.EncodeToString(i.Key.Seed()),
		OfferNonce: i.OfferNonce, CheckNonce: i.CheckNonce}
	if len(i.ServerKey) > 0 {
		f.ServerKey = deviceauth.EncodeKey(i.ServerKey)
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := fileops.WritePrivate(path, append(raw, '\n'), like); err != nil {
		return fmt.Errorf("store the machine's identity in %s: %w", path, err)
	}
	return nil
}

// Update stores the next stage of an identity. It refuses when the file holds another machine
// key by now: somebody paired the machine while the agent was running.
func (i *Identity) Update(path string) error {
	stored, err := Load(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && !bytes.Equal(stored.Key, i.Key) {
		return fmt.Errorf("%s holds another identity by now; restart the agent to use it", path)
	}
	return i.Save(path, "")
}

// StateUnknown means that the server refuses the machine's key: it doesn't know it any more.
const StateUnknown = "unknown"

// State is the last thing the server said about this machine, for other programs on it. It
// doesn't say whether the machine is connected.
type State struct {
	Name  string `json:"clientId"`
	State string `json:"state"` // one of deviceauth's, or StateUnknown
	Scope string `json:"scope,omitempty"`
	At    int64  `json:"at"` // milliseconds since 1970, when it became this
}

// StatePath is where the state goes, beside the identity.
func StatePath(identityFile string) string {
	return filepath.Join(filepath.Dir(identityFile), "state.json")
}

// Save stores the state in one go.
func (s State) Save(path, like string) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return fileops.WritePrivate(path, append(raw, '\n'), like)
}

// LoadState reads what Save wrote.
func LoadState(path string) (State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return State{}, err
	}
	var s State
	return s, json.Unmarshal(raw, &s)
}
