// Package deviceauth is how a machine proves which one it is to the control plane, and the
// control plane to the machine. Agent and server both use it, so that they can't differ.
//
// Every machine makes an Ed25519 key of its own, whose private half never leaves it. The
// server keeps the public half, and has a key of its own that machines pin when they register.
// No secret is shared between machines. docs/DEVICE-IDENTITY.md describes the whole protocol.
package deviceauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// What a signature is for goes first in what is signed, so that one made for one purpose is
// never good for another.
const (
	purposeRegister = "compute-agent-register-v1"
	purposeMigrate  = "compute-agent-migrate-v1"
	purposeConnect  = "compute-agent-connect-v1"
	purposeWelcome  = "compute-agent-welcome-v1"
	purposeSession  = "compute-agent-session-v1"
	purposeCheck    = "compute-agent-check-v1"
)

// MaxClockSkew is how old or new a registration may be.
const MaxClockSkew = 5 * time.Minute

// The states of a registered machine. A revoked one is refused when it connects.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRevoked  = "revoked"
)

// What the server may ask of an approved machine.
const (
	// ScopeReporting: metrics only. The server sends it no commands but the update of the agent.
	ScopeReporting = "reporting"
	// ScopeFull: everything the machine's own configuration allows.
	ScopeFull = "full"
)

var (
	ErrBadKey       = errors.New("deviceauth: not an Ed25519 public key")
	ErrBadSignature = errors.New("deviceauth: the signature is wrong")
	ErrStale        = errors.New("deviceauth: the time is too far off")
	ErrBadName      = errors.New("deviceauth: a machine's name is 1 to 128 letters, digits, dots, dashes and underscores")
	ErrBadCode      = errors.New("deviceauth: not a pairing code")
)

// EncodeKey writes a public key as it goes over the wire and into files.
func EncodeKey(key ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(key) }

// DecodeKey reads what EncodeKey wrote.
func DecodeKey(text string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrBadKey
	}
	return ed25519.PublicKey(raw), nil
}

// Fingerprint names a key in full, for logs and the audit trail.
func Fingerprint(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// CheckName says whether a machine may be called this.
func CheckName(name string) error {
	if len(name) == 0 || len(name) > 128 {
		return ErrBadName
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return ErrBadName
		}
	}
	return nil
}

// NewNonce is 32 random bytes in hex.
func NewNonce() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// message joins the parts so that no two lists of parts give the same bytes.
func message(purpose string, parts ...string) []byte {
	out := []byte(purpose)
	for _, part := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}

func sign(key ed25519.PrivateKey, purpose string, parts ...string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, message(purpose, parts...)))
}

func verify(key ed25519.PublicKey, signature, purpose string, parts ...string) error {
	if len(key) != ed25519.PublicKeySize {
		return ErrBadKey
	}
	raw, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(key, message(purpose, parts...), raw) {
		return ErrBadSignature
	}
	return nil
}

// Registration is what a machine sends with a pairing code to be registered.
type Registration struct {
	Name      string `json:"clientId"`
	PublicKey string `json:"publicKey"`
	Code      string `json:"code"`
	Ts        int64  `json:"ts"` // milliseconds since 1970
	Signature string `json:"sig"`
}

// NewRegistration makes the request, signed with the key it is about.
func NewRegistration(key ed25519.PrivateKey, name, code string, now time.Time) (Registration, error) {
	if err := CheckName(name); err != nil {
		return Registration{}, err
	}
	code, err := NormalizeCode(code)
	if err != nil {
		return Registration{}, err
	}
	r := Registration{Name: name, PublicKey: EncodeKey(key.Public().(ed25519.PublicKey)), Code: code, Ts: now.UnixMilli()}
	r.Signature = sign(key, purposeRegister, r.parts()...)
	return r, nil
}

func (r Registration) parts() []string {
	return []string{r.Name, r.PublicKey, r.Code, fmt.Sprint(r.Ts)}
}

// Verify checks all of it but whether the code is a good one, and gives the key.
func (r Registration) Verify(now time.Time) (ed25519.PublicKey, error) {
	if err := CheckName(r.Name); err != nil {
		return nil, err
	}
	key, err := DecodeKey(r.PublicKey)
	if err != nil {
		return nil, err
	}
	if off := now.Sub(time.UnixMilli(r.Ts)); off > MaxClockSkew || off < -MaxClockSkew {
		return nil, ErrStale
	}
	return key, verify(key, r.Signature, purposeRegister, r.parts()...)
}

// Registered is the server's answer to a registration, and to a migration.
type Registered struct {
	ServerKey string `json:"serverPublicKey"`
	// Nonce is made by the server after it has the machine's key, so nobody can look for a key
	// that gives a check number they want.
	Nonce string `json:"nonce"`
	State string `json:"state"`
}

// SignMigration proves, on a connection made with the shared secret, that the machine holds the
// key it wants to use from now on. nonce is the server's, from its offer.
func SignMigration(key ed25519.PrivateKey, name, nonce string) string {
	return sign(key, purposeMigrate, name, nonce)
}

// VerifyMigration checks what SignMigration made.
func VerifyMigration(key ed25519.PublicKey, signature, name, nonce string) error {
	return verify(key, signature, purposeMigrate, name, nonce)
}

// Session is one connection. Both sides put a nonce of their own into it, so neither can be made
// to take a signature from another one.
type Session struct {
	Name        string
	ServerNonce string
	AgentNonce  string
}

// ID names the session. Commands are signed for it (see pkg/cmdsig).
func (s Session) ID() string {
	sum := sha256.Sum256(message(purposeSession, s.Name, s.ServerNonce, s.AgentNonce))
	return hex.EncodeToString(sum[:])
}

// SignConnect is the machine's proof. server is the key it pinned, so the proof is of no use to
// another server.
func (s Session) SignConnect(key ed25519.PrivateKey, server ed25519.PublicKey) string {
	return sign(key, purposeConnect, s.ID(), EncodeKey(server))
}

// VerifyConnect checks the machine's proof.
func (s Session) VerifyConnect(machine ed25519.PublicKey, signature string, server ed25519.PublicKey) error {
	return verify(machine, signature, purposeConnect, s.ID(), EncodeKey(server))
}

// SignWelcome is the server's proof, with what it says about the machine.
func (s Session) SignWelcome(server ed25519.PrivateKey, state, scope string) string {
	return sign(server, purposeWelcome, s.ID(), state, scope)
}

// VerifyWelcome checks the server's proof against the key the machine pinned.
func (s Session) VerifyWelcome(server ed25519.PublicKey, signature, state, scope string) error {
	return verify(server, signature, purposeWelcome, s.ID(), state, scope)
}

// CheckNumber is what the machine and the dashboard both show, for a person to compare before
// they approve the machine: "123-456".
func CheckNumber(machine, server ed25519.PublicKey, nonce string) string {
	sum := sha256.Sum256(message(purposeCheck, EncodeKey(machine), EncodeKey(server), nonce))
	n := binary.BigEndian.Uint64(sum[:8]) % 1_000_000
	return fmt.Sprintf("%03d-%03d", n/1000, n%1000)
}

// No I, L, O or U: they are taken for others, or make words.
const codeLetters = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// codeLength letters are 50 random bits.
const codeLength = 10

// NewCode makes a pairing code, as people read it: "ABCDE-FGHJK".
func NewCode() (string, error) {
	var out strings.Builder
	for i := 0; i < codeLength; i++ {
		if i == codeLength/2 {
			out.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(codeLetters))))
		if err != nil {
			return "", err
		}
		out.WriteByte(codeLetters[n.Int64()])
	}
	return out.String(), nil
}

// NormalizeCode takes a code as somebody typed it, in any case and with any dashes and spaces.
func NormalizeCode(typed string) (string, error) {
	var out strings.Builder
	for _, c := range strings.ToUpper(typed) {
		switch c {
		case '-', ' ':
			continue
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if !strings.ContainsRune(codeLetters, c) {
			return "", ErrBadCode
		}
		out.WriteRune(c)
	}
	if out.Len() != codeLength {
		return "", ErrBadCode
	}
	return out.String(), nil
}

// HashCode is what the server keeps of a code.
func HashCode(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}
