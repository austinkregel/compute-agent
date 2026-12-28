package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"nhooyr.io/websocket"

	"github.com/austinkregel/compute-agent/pkg/cmdsig"
	"github.com/austinkregel/compute-agent/pkg/deviceauth"
)

// The codes that the server closes a connection with, from docs/DEVICE-IDENTITY.md.
const (
	closeNotAccepted websocket.StatusCode = 4401
	closeRevoked     websocket.StatusCode = 4403
)

// handshakeWithin bounds the exchange before the server has proved itself. The server gives the
// agent 10 seconds for its part of it.
var handshakeWithin = 20 * time.Second

var (
	// ErrRevoked is returned when the server says that this machine is revoked.
	ErrRevoked = errors.New("transport: the control plane has revoked this machine")
	// ErrNotAccepted is returned when the server refuses the machine's key.
	ErrNotAccepted = errors.New("transport: the control plane doesn't accept this machine's key")
	// ErrWrongServer is returned when the server can't prove that it is the one this machine
	// was registered with.
	ErrWrongServer = errors.New("transport: this isn't the control plane that the machine is registered with")
)

// Keys are what a machine connects with, instead of a shared secret.
type Keys struct {
	Own    ed25519.PrivateKey
	Server ed25519.PublicKey // the one the machine pinned
	// Confirmed says that the server is known to have the machine's key. The shared secret is
	// never used then.
	Confirmed bool
}

// DeviceState is what the server says about this machine.
type DeviceState struct {
	State string `json:"state"`
	Scope string `json:"scope"`
}

// IdentityOffer asks a machine that uses the shared secret to register a key of its own.
type IdentityOffer struct {
	ServerKey string `json:"serverPublicKey"`
	Nonce     string `json:"nonce"`
}

// reportingCommands are the ones that a machine takes that only reports.
var reportingCommands = map[string]bool{
	"device_state": true,
	"agent_update": true,
}

// Reconnect ends the connection once the message at hand is dealt with, for another one to
// follow. Only handlers may call it.
func (c *Client) Reconnect() { c.leave.Store(true) }

// withSharedSecret tells whether this connection was made with the shared secret, which is the
// only kind that a machine is offered a key on.
func (c *Client) withSharedSecret(event string) bool {
	if c.keyed.Load() {
		c.log.Warn("ignoring command: this machine uses its own key already", "event", event)
		return false
	}
	return true
}

// keysToUse is what the next connection is made with; nil is the shared secret. While it isn't
// known whether the server registered the machine's key, the two take turns, the secret first:
// the server takes exactly one of them.
func (c *Client) keysToUse() *Keys {
	if c.cfg.Keys == nil {
		return nil
	}
	keys := c.cfg.Keys()
	if keys == nil || keys.Confirmed || c.cfg.AuthToken == "" || c.tryKey {
		return keys
	}
	return nil
}

func (c *Client) connectWithKey(ctx context.Context, keys *Keys) error {
	u, err := url.Parse(c.cfg.ServerURL)
	if err != nil {
		return fmt.Errorf("parse server URL: %w", err)
	}
	u.Path = c.cfg.SocketPath
	q := u.Query()
	q.Set("auth", "key")
	u.RawQuery = q.Encode()

	handshake, cancel := context.WithTimeout(ctx, handshakeWithin)
	defer cancel()
	conn, _, err := websocket.Dial(handshake, u.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: c.httpTransport()},
	})
	if err != nil {
		return fmt.Errorf("websocket dial: %w", err)
	}
	defer conn.CloseNow()

	session, said, err := c.shakeHands(handshake, conn, keys)
	if err != nil {
		return c.refused(err, keys)
	}

	verifier := cmdsig.NewKeyVerifier(keys.Server, session.ID())
	if c.cfg.MaxClockSkew > 0 {
		verifier.SetMaxClockSkew(c.cfg.MaxClockSkew)
	}
	c.setVerifier(verifier)
	c.keyed.Store(true)
	c.helloAcked.Store(true)
	conn.SetReadLimit(1 << 20)
	// Only now can anything be sent: before, the server might have been any.
	c.setConn(conn)
	c.touchTraffic()
	c.log.Info("agent websocket connected with the machine's key", "state", said.State, "scope", said.Scope)
	if c.handlers.Welcomed != nil {
		c.handlers.Welcomed(said)
	}
	if c.handlers.Hello != nil {
		c.handlers.Hello()
	}
	return c.refused(c.serve(ctx, conn), keys)
}

// shakeHands proves the machine to the server, and the server to the machine.
func (c *Client) shakeHands(ctx context.Context, conn *websocket.Conn, keys *Keys) (deviceauth.Session, DeviceState, error) {
	session := deviceauth.Session{Name: c.cfg.ClientID}
	conn.SetReadLimit(4 << 10)

	var challenge struct {
		Nonce string `json:"nonce"`
	}
	if err := expect(ctx, conn, "challenge", &challenge); err != nil {
		return session, DeviceState{}, err
	}
	if challenge.Nonce == "" {
		return session, DeviceState{}, errors.New("the server's challenge has no nonce")
	}
	nonce, err := deviceauth.NewNonce()
	if err != nil {
		return session, DeviceState{}, err
	}
	session.ServerNonce, session.AgentNonce = challenge.Nonce, nonce

	data, err := json.Marshal(map[string]string{
		"clientId": c.cfg.ClientID, "nonce": nonce, "sig": session.SignConnect(keys.Own, keys.Server),
	})
	if err != nil {
		return session, DeviceState{}, err
	}
	hello, err := json.Marshal(Message{Event: "hello", Data: data})
	if err != nil {
		return session, DeviceState{}, err
	}
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		return session, DeviceState{}, fmt.Errorf("write: %w", err)
	}

	var welcome struct {
		DeviceState
		Sig string `json:"sig"`
	}
	if err := expect(ctx, conn, "hello_ack", &welcome); err != nil {
		return session, DeviceState{}, err
	}
	if err := session.VerifyWelcome(keys.Server, welcome.Sig, welcome.State, welcome.Scope); err != nil {
		return session, DeviceState{}, fmt.Errorf("%w: %v", ErrWrongServer, err)
	}
	if welcome.State != deviceauth.StatePending && welcome.State != deviceauth.StateApproved {
		return session, DeviceState{}, fmt.Errorf("the server says that this machine is %q, which this agent doesn't know", welcome.State)
	}
	return session, welcome.DeviceState, nil
}

// expect reads the one message that may come now.
func expect(ctx context.Context, conn *websocket.Conn, event string, into any) error {
	_, raw, err := conn.Read(ctx)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	var msg Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		return fmt.Errorf("read %s: %w", event, err)
	}
	if msg.Event != event {
		return fmt.Errorf("the server sent %q where %q belongs", msg.Event, event)
	}
	if err := json.Unmarshal(msg.Data, into); err != nil {
		return fmt.Errorf("read %s: %w", event, err)
	}
	return nil
}

// refused passes on what the server closed a connection for.
func (c *Client) refused(err error, keys *Keys) error {
	var reason error
	switch websocket.CloseStatus(err) {
	case closeRevoked:
		reason = ErrRevoked
	case closeNotAccepted:
		reason = ErrNotAccepted
		if !keys.Confirmed && !c.helloAcked.Load() {
			// As expected while the server doesn't have the key yet.
			return fmt.Errorf("%w: %v", reason, err)
		}
	default:
		return err
	}
	if c.handlers.Refused != nil {
		c.handlers.Refused(reason == ErrRevoked)
	}
	return fmt.Errorf("%w: %v", reason, err)
}
