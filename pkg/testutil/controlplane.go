package testutil

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"time"

	"nhooyr.io/websocket"

	"github.com/austinkregel/compute-agent/pkg/cmdsig"
	"github.com/austinkregel/compute-agent/pkg/deviceauth"
)

// ControlPlane stands in for the server's side of docs/DEVICE-IDENTITY.md.
type ControlPlane struct {
	*httptest.Server
	Key ed25519.PrivateKey

	mu        sync.Mutex
	authToken string // "" doesn't take the shared secret
	codes     map[string]bool
	machines  map[string]*Machine
	session   *planeSession
	how       []string
	messages  []Message
	// What goes wrong.
	loseAnswer bool               // register, but close instead of identity_accepted
	muteOffers bool               // ignore identity_register
	impostor   ed25519.PrivateKey // signs welcomes with this instead of Key
}

// Machine is one the server knows.
type Machine struct {
	Key          ed25519.PublicKey
	State, Scope string
	Nonce        string // for the check number
}

// Message is one that an agent sent.
type Message struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

type planeSession struct {
	conn   *websocket.Conn
	signer *cmdsig.Signer
	keyed  bool
	name   string
}

// NewControlPlane starts one on this machine's loopback address.
func NewControlPlane(authToken string) *ControlPlane {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	p := &ControlPlane{Key: key, authToken: authToken, codes: map[string]bool{}, machines: map[string]*Machine{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/devices/register", p.register)
	mux.HandleFunc("GET /ws/agent", p.connect)
	p.Server = httptest.NewServer(mux)
	return p
}

// Set changes the server's settings.
func (p *ControlPlane) Set(change func(p *Settings)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := Settings{&p.authToken, &p.loseAnswer, &p.muteOffers, &p.impostor}
	change(&s)
}

// Settings are what Set can change.
type Settings struct {
	AuthToken  *string
	LoseAnswer *bool
	MuteOffers *bool
	Impostor   *ed25519.PrivateKey
}

// Code makes a pairing code.
func (p *ControlPlane) Code() string {
	code, err := deviceauth.NewCode()
	if err != nil {
		panic(err)
	}
	normal, _ := deviceauth.NormalizeCode(code)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.codes[deviceauth.HashCode(normal)] = true
	return code
}

// Machine gives what the server knows of one, or nil.
func (p *ControlPlane) Machine(name string) *Machine {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m := p.machines[name]; m != nil {
		same := *m
		return &same
	}
	return nil
}

// Put sets or, with nil, removes a machine.
func (p *ControlPlane) Put(name string, m *Machine) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m == nil {
		delete(p.machines, name)
		return
	}
	p.machines[name] = m
}

// Connections lists how agents connected: "secret", "key", or either with " refused".
func (p *ControlPlane) Connections() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.how)
}

// Messages lists what agents sent under a name.
func (p *ControlPlane) Messages(event string) []json.RawMessage {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []json.RawMessage
	for _, m := range p.messages {
		if m.Event == event {
			out = append(out, m.Data)
		}
	}
	return out
}

// Command signs one for the agent that is connected, and sends it.
func (p *ControlPlane) Command(event string, payload any) error {
	p.mu.Lock()
	s := p.session
	p.mu.Unlock()
	if s == nil {
		return errors.New("no agent is connected")
	}
	return s.command(event, payload)
}

// Drop closes the connection with the agent.
func (p *ControlPlane) Drop(code websocket.StatusCode, reason string) {
	p.mu.Lock()
	s := p.session
	p.mu.Unlock()
	if s != nil {
		s.conn.Close(code, reason)
	}
}

func (s *planeSession) command(event string, payload any) error {
	envelope, err := s.signer.Sign(event, payload)
	if err != nil {
		return err
	}
	return send(s.conn, "signed_command", envelope)
}

func send(conn *websocket.Conn, event string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(Message{event, data})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return conn.Write(ctx, websocket.MessageText, raw)
}

func (p *ControlPlane) register(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, word string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"error":%q}`, word)
	}
	var asked deviceauth.Registration
	if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
		refuse(400, "bad_request")
		return
	}
	key, err := asked.Verify(time.Now())
	if err != nil {
		refuse(400, "bad_request")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	hash := deviceauth.HashCode(asked.Code)
	if !p.codes[hash] {
		refuse(403, "bad_code")
		return
	}
	if p.machines[asked.Name] != nil {
		refuse(409, "name_taken")
		return
	}
	delete(p.codes, hash)
	_ = json.NewEncoder(w).Encode(p.add(asked.Name, key))
}

// add needs p.mu.
func (p *ControlPlane) add(name string, key ed25519.PublicKey) deviceauth.Registered {
	nonce, err := deviceauth.NewNonce()
	if err != nil {
		panic(err)
	}
	p.machines[name] = &Machine{Key: key, State: deviceauth.StatePending, Nonce: nonce}
	return deviceauth.Registered{ServerKey: deviceauth.EncodeKey(p.Key.Public().(ed25519.PublicKey)), Nonce: nonce, State: deviceauth.StatePending}
}

func (p *ControlPlane) note(how string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.how = append(p.how, how)
}

func (p *ControlPlane) connect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("auth") == "key" {
		p.connectWithKey(w, r)
		return
	}
	name, ts := r.URL.Query().Get("clientId"), r.URL.Query().Get("ts")
	p.mu.Lock()
	secret, known := p.authToken, p.machines[name] != nil
	p.mu.Unlock()
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, `{"clientId":"%s","ts":%s}`, name, ts)
	if secret == "" || known || r.URL.Query().Get("sig") != hex.EncodeToString(mac.Sum(nil)) {
		p.note("secret refused")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	nonce, _ := cmdsig.GenerateSessionNonce()
	s := &planeSession{conn: conn, name: name, signer: cmdsig.NewSigner(cmdsig.DeriveSessionKey(secret, nonce))}
	if send(conn, "hello_ack", map[string]string{"sessionNonce": nonce}) != nil {
		return
	}
	p.note("secret")
	offer, _ := deviceauth.NewNonce()
	if s.command("identity_offer", map[string]string{
		"serverPublicKey": deviceauth.EncodeKey(p.Key.Public().(ed25519.PublicKey)), "nonce": offer}) != nil {
		return
	}
	p.serve(r.Context(), s, offer)
}

func (p *ControlPlane) connectWithKey(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	refuse := func() {
		p.note("key refused")
		conn.Close(4401, "authentication failed")
	}
	nonce, _ := deviceauth.NewNonce()
	if send(conn, "challenge", map[string]string{"nonce": nonce}) != nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		return
	}
	var msg Message
	var hello struct {
		Name  string `json:"clientId"`
		Nonce string `json:"nonce"`
		Sig   string `json:"sig"`
	}
	if json.Unmarshal(raw, &msg) != nil || msg.Event != "hello" || json.Unmarshal(msg.Data, &hello) != nil {
		refuse()
		return
	}
	m := p.Machine(hello.Name)
	session := deviceauth.Session{Name: hello.Name, ServerNonce: nonce, AgentNonce: hello.Nonce}
	if m == nil || session.VerifyConnect(m.Key, hello.Sig, p.Key.Public().(ed25519.PublicKey)) != nil {
		refuse()
		return
	}
	if m.State == deviceauth.StateRevoked {
		p.note("key refused")
		conn.Close(4403, "revoked")
		return
	}
	p.mu.Lock()
	signs := p.Key
	if p.impostor != nil {
		signs = p.impostor
	}
	p.mu.Unlock()
	if send(conn, "hello_ack", map[string]string{"state": m.State, "scope": m.Scope, "sig": session.SignWelcome(signs, m.State, m.Scope)}) != nil {
		return
	}
	p.note("key")
	p.serve(r.Context(), &planeSession{conn: conn, name: hello.Name, keyed: true, signer: cmdsig.NewKeySigner(signs, session.ID())}, "")
}

func (p *ControlPlane) serve(ctx context.Context, s *planeSession, offer string) {
	s.conn.SetReadLimit(1 << 20)
	p.mu.Lock()
	p.session = s
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.session == s {
			p.session = nil
		}
	}()
	for {
		_, raw, err := s.conn.Read(ctx)
		if err != nil {
			return
		}
		var msg Message
		if json.Unmarshal(raw, &msg) != nil {
			return
		}
		p.mu.Lock()
		p.messages = append(p.messages, msg)
		mute, lose := p.muteOffers, p.loseAnswer
		p.mu.Unlock()
		if msg.Event != "identity_register" || s.keyed || mute {
			continue
		}
		var asked struct {
			PublicKey string `json:"publicKey"`
			Sig       string `json:"sig"`
		}
		if json.Unmarshal(msg.Data, &asked) != nil {
			return
		}
		key, err := deviceauth.DecodeKey(asked.PublicKey)
		if err != nil || deviceauth.VerifyMigration(key, asked.Sig, s.name, offer) != nil {
			return
		}
		p.mu.Lock()
		answer := p.add(s.name, key)
		p.mu.Unlock()
		if lose {
			return
		}
		if s.command("identity_accepted", answer) != nil {
			return
		}
	}
}
