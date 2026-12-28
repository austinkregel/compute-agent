package transport

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"nhooyr.io/websocket"

	"github.com/austinkregel/compute-agent/pkg/cmdsig"
	"github.com/austinkregel/compute-agent/pkg/deviceauth"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

func keyedClient(t *testing.T, plane *testutil.ControlPlane, state string, handlers Handlers) *Client {
	t.Helper()
	public, own, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	plane.Put("box", &testutil.Machine{Key: public, State: state, Scope: deviceauth.ScopeFull})
	keys := &Keys{Own: own, Server: plane.Key.Public().(ed25519.PublicKey), Confirmed: true}
	client, err := New(completed(Config{ServerURL: plane.URL, ClientID: "box", AuthToken: "secret", Keys: func() *Keys { return keys },
		ReconnectMin: 10 * time.Millisecond, ReconnectMax: 20 * time.Millisecond}), testLog(t), handlers)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// completed sets what the agent's config always has.
func completed(cfg Config) Config {
	cfg.SocketPath = "/ws/agent"
	cfg.HeartbeatInterval, cfg.PongTimeout, cfg.MaxClockSkew = 20*time.Second, 90*time.Second, 5*time.Minute
	if cfg.ReconnectMin == 0 {
		cfg.ReconnectMin, cfg.ReconnectMax = time.Second, 30*time.Second
	}
	return cfg
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("it never came to this: %s", what)
}

func TestConnectWithKey(t *testing.T) {
	// The time for the handshake must not end the connection.
	was := handshakeWithin
	handshakeWithin = 300 * time.Millisecond
	defer func() { handshakeWithin = was }()

	plane := testutil.NewControlPlane("secret")
	defer plane.Close()
	got := make(chan any, 10)
	client := keyedClient(t, plane, deviceauth.StateApproved, Handlers{
		Welcomed:      func(s DeviceState) { got <- s },
		Hello:         func() { got <- "hello" },
		DeviceState:   func(s DeviceState) { got <- s },
		ShellClose:    func(s ShellClose) { got <- s },
		IdentityOffer: func(IdentityOffer) { got <- "an offer" },
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = client.Run(ctx) }()
	next := func(want any) {
		t.Helper()
		select {
		case is := <-got:
			if !reflect.DeepEqual(is, want) {
				t.Fatalf("got %v, want %v", is, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%v never came", want)
		}
	}
	next(DeviceState{"approved", "full"})
	next("hello")
	time.Sleep(2 * handshakeWithin)
	for _, command := range []struct {
		event   string
		payload any
	}{
		{"identity_offer", IdentityOffer{"key", "nonce"}}, // ignored: it has its key
		{"device_state", DeviceState{"pending", ""}},
		{"shell_close", ShellClose{"s"}},
	} {
		if err := plane.Command(command.event, command.payload); err != nil {
			t.Fatal(err)
		}
	}
	next(DeviceState{"pending", ""})
	next(ShellClose{"s"})
	if how := plane.Connections(); !reflect.DeepEqual(how, []string{"key"}) {
		t.Errorf("connections: %v", how)
	}
}

func TestKeyRefused(t *testing.T) {
	plane := testutil.NewControlPlane("secret")
	defer plane.Close()

	t.Run("wrong server", func(t *testing.T) {
		_, impostor, _ := ed25519.GenerateKey(nil)
		plane.Set(func(s *testutil.Settings) { *s.Impostor = impostor })
		defer plane.Set(func(s *testutil.Settings) { *s.Impostor = nil })
		called := func() { t.Error("the agent talked to the wrong server") }
		client := keyedClient(t, plane, deviceauth.StateApproved, Handlers{Hello: called, Welcomed: func(DeviceState) { called() }})
		if err := client.connectOnce(within(t, 5*time.Second)); !errors.Is(err, ErrWrongServer) {
			t.Errorf("got %v", err)
		}
		if err := client.Emit("stats", 1); !errors.Is(err, ErrNotConnected) {
			t.Errorf("emit: %v", err)
		}
	})
	t.Run("unknown machine", func(t *testing.T) {
		var revoked []bool
		client := keyedClient(t, plane, deviceauth.StateApproved, Handlers{Refused: func(r bool) { revoked = append(revoked, r) }})
		plane.Put("box", nil)
		if err := client.connectOnce(within(t, 5*time.Second)); !errors.Is(err, ErrNotAccepted) {
			t.Errorf("got %v", err)
		}
		if !reflect.DeepEqual(revoked, []bool{false}) {
			t.Errorf("refused: %v", revoked)
		}
	})
	t.Run("revoked", func(t *testing.T) {
		var revoked atomic.Int32
		client := keyedClient(t, plane, deviceauth.StateRevoked, Handlers{Refused: func(r bool) {
			if r {
				revoked.Add(1)
			}
		}})
		client.cfg.RevokedRetry = 400 * time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { _ = client.Run(ctx) }()
		time.Sleep(200 * time.Millisecond)
		if n := revoked.Load(); n != 1 {
			t.Errorf("%d tries before the time for a revoked machine was over", n)
		}
		wait(t, "another try", func() bool { return revoked.Load() == 2 })
	})
}

func TestNewRevokedRetryDefault(t *testing.T) {
	client, err := New(completed(Config{ServerURL: "https://example.com", ClientID: "box", AuthToken: "x"}), nil, Handlers{})
	if err != nil {
		t.Fatal(err)
	}
	if client.cfg.RevokedRetry != 15*time.Minute {
		t.Errorf("got %v", client.cfg.RevokedRetry)
	}
}

// A server that shows a recorded session again, and one that goes on wrongly after the welcome.
func TestKeyReplay(t *testing.T) {
	serverPublic, server, _ := ed25519.GenerateKey(nil)
	machinePublic, own, _ := ed25519.GenerateKey(nil)
	say := func(conn *websocket.Conn, event string, payload any) {
		data, _ := json.Marshal(payload)
		sendJSON(conn, Message{Event: event, Data: data})
	}
	// Runs the server's side up to the welcome, or an old welcome.
	greet := func(conn *websocket.Conn, welcome json.RawMessage) (deviceauth.Session, json.RawMessage) {
		say(conn, "challenge", map[string]string{"nonce": "the same nonce every time"})
		_, raw, err := conn.Read(context.Background())
		if err != nil {
			return deviceauth.Session{}, nil
		}
		var msg Message
		var hello struct{ ClientID, Nonce, Sig string }
		_ = json.Unmarshal(raw, &msg)
		_ = json.Unmarshal(msg.Data, &hello)
		s := deviceauth.Session{Name: hello.ClientID, ServerNonce: "the same nonce every time", AgentNonce: hello.Nonce}
		if err := s.VerifyConnect(machinePublic, hello.Sig, serverPublic); err != nil {
			t.Error(err)
		}
		if welcome == nil {
			welcome, _ = json.Marshal(map[string]string{"state": "approved", "scope": "full", "sig": s.SignWelcome(server, "approved", "full")})
		}
		sendJSON(conn, Message{Event: "hello_ack", Data: welcome})
		return s, welcome
	}
	var recorded json.RawMessage
	var command *cmdsig.SignedEnvelope
	round := 0
	srv := mockWSServer(t, func(conn *websocket.Conn) {
		round++
		if round == 2 {
			greet(conn, recorded)
			return
		}
		session, welcome := greet(conn, nil)
		if round == 1 {
			recorded = welcome
			command, _ = cmdsig.NewKeySigner(server, session.ID()).Sign("shell_close", ShellClose{"s"})
			say(conn, "signed_command", command)
		}
		say(conn, "signed_command", command) // the first round's, again
		// A hello_ack as for the shared secret must not bring in another key.
		say(conn, "hello_ack", map[string]string{"sessionNonce": "0123456789"})
		forged, _ := cmdsig.NewSigner(cmdsig.DeriveSessionKey("", "0123456789")).Sign("shell_close", ShellClose{"forged"})
		say(conn, "signed_command", forged)
		for { // what the agent answers
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			_, _, err := conn.Read(ctx)
			cancel()
			if err != nil {
				return
			}
		}
	})
	defer srv.Close()

	var ran []string
	client, err := New(completed(Config{ServerURL: srv.URL, ClientID: "box", Keys: func() *Keys { return &Keys{Own: own, Server: serverPublic, Confirmed: true} }}),
		testLog(t), Handlers{ShellClose: func(s ShellClose) { ran = append(ran, s.Session) }})
	if err != nil {
		t.Fatal(err)
	}
	_ = client.connectOnce(within(t, 5*time.Second))
	if !reflect.DeepEqual(ran, []string{"s"}) {
		t.Errorf("in the same session: %v", ran)
	}
	if err := client.connectOnce(within(t, 5*time.Second)); !errors.Is(err, ErrWrongServer) {
		t.Errorf("an old welcome: %v", err)
	}
	_ = client.connectOnce(within(t, 5*time.Second))
	if !reflect.DeepEqual(ran, []string{"s"}) {
		t.Errorf("a command from another session: %v", ran)
	}
}

// Anything but the protocol ends the connection.
func TestKeyHandshakeOrder(t *testing.T) {
	_, own, _ := ed25519.GenerateKey(nil)
	server, _, _ := ed25519.GenerateKey(nil)
	for name, first := range map[string]Message{
		"a welcome first":   {Event: "hello_ack", Data: json.RawMessage(`{"sessionNonce":"0123456789"}`)},
		"a command first":   {Event: "signed_command", Data: json.RawMessage(`{}`)},
		"an empty nonce":    {Event: "challenge", Data: json.RawMessage(`{"nonce":""}`)},
		"far too much text": {Event: "challenge", Data: json.RawMessage(`{"nonce":"` + longText() + `"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				sendJSON(conn, first)
				if _, _, err := conn.Read(context.Background()); err == nil {
					t.Error("the agent went on")
				}
			}))
			defer srv.Close()
			client, err := New(completed(Config{ServerURL: srv.URL, ClientID: "box", Keys: func() *Keys { return &Keys{Own: own, Server: server, Confirmed: true} }}),
				testLog(t), Handlers{Hello: func() { t.Error("hello") }})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.connectOnce(within(t, 5*time.Second)); err == nil {
				t.Error("no error")
			}
		})
	}
}

func longText() string {
	text := make([]byte, 5000)
	for i := range text {
		text[i] = 'a'
	}
	return string(text)
}

// commandsInCode are the events that dispatchSignedCommand knows, taken from the source, so that
// a new one can't be forgotten here.
func commandsInCode(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "transport.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "dispatchSignedCommand" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			sw, ok := n.(*ast.SwitchStmt)
			if !ok {
				return true
			}
			for _, c := range sw.Body.List {
				for _, value := range c.(*ast.CaseClause).List {
					literal, ok := value.(*ast.BasicLit)
					if !ok {
						t.Fatal("a case that isn't a plain name")
					}
					event, err := strconv.Unquote(literal.Value)
					if err != nil {
						t.Fatal(err)
					}
					events = append(events, event)
				}
			}
			return false
		})
	}
	return events
}

func TestReportingOnlyRefusesCommands(t *testing.T) {
	events := commandsInCode(t)
	if len(events) < 35 {
		t.Fatalf("only %d commands found in the source", len(events))
	}
	plane := testutil.NewControlPlane("")
	defer plane.Close()

	// Every handler there is counts its calls.
	var called []string
	var handlers Handlers
	all := reflect.ValueOf(&handlers).Elem()
	for i := range all.NumField() {
		name := all.Type().Field(i).Name
		if name == "Welcomed" || name == "Hello" || name == "Disconnected" || name == "Refused" {
			continue
		}
		all.Field(i).Set(reflect.MakeFunc(all.Field(i).Type(), func([]reflect.Value) []reflect.Value {
			called = append(called, name)
			return nil
		}))
	}
	client := keyedClient(t, plane, deviceauth.StateApproved, handlers)
	client.cfg.ReportingOnly = true
	client.CapabilityGate = func(string) bool { return true }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = client.Run(ctx) }()
	wait(t, "connected", func() bool { return client.currentConn() != nil })

	want := map[string]bool{}
	for _, event := range append(events, "something_new") {
		if event != "device_state" && event != "agent_update" {
			want[event] = true
		}
		client.dispatchSignedCommand(event, json.RawMessage(`{}`))
	}
	if !reflect.DeepEqual(called, []string{"DeviceState", "UpdateAgent"}) {
		t.Errorf("called: %v", called)
	}
	wait(t, "all refusals", func() bool { return len(plane.Messages("command_rejected")) >= len(want) })
	for _, raw := range plane.Messages("command_rejected") {
		var refused struct{ Event, Error string }
		if err := json.Unmarshal(raw, &refused); err != nil || refused.Error != "reporting_only" || !want[refused.Event] {
			t.Errorf("refused %+v, %v", refused, err)
		}
		delete(want, refused.Event)
	}
	if len(want) > 0 {
		t.Errorf("not refused: %v", want)
	}
}

// within bounds a connection that has to end by itself.
func within(t *testing.T, limit time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	t.Cleanup(cancel)
	return ctx
}
