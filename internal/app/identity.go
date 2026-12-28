package app

import (
	"bytes"
	"errors"
	"sync"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/deviceauth"
	"github.com/austinkregel/compute-agent/pkg/identity"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/transport"
)

// refusalsUntilUnknown is how often in a row the server has to refuse the machine's key before
// that is taken for more than a bad moment: it answers a hello that came too late the same way.
const refusalsUntilUnknown = 3

// identityKeeper holds this machine's identity while the agent runs, moves it off the shared
// secret, and notes what the server says about it. docs/DEVICE-IDENTITY.md has the steps.
//
// What a step needs is stored before the step is taken, so the agent can be stopped anywhere:
//   - with a new key that nobody knows, it starts over;
//   - with an offer that was answered, the server may have the key or not. The agent has the
//     server's key by then, so it can tell by trying (see transport.Client.keysToUse);
//   - with the server's answer, only the shared secret is left to be taken out of the config.
type identityKeeper struct {
	cfg       *config.Config
	log       *logging.Logger
	emit      func(event string, payload any) error
	reconnect func()

	mu         sync.Mutex
	id         *identity.Identity // nil without one
	secretLeft bool               // the shared secret is still there, unused
	logged     string             // the state that was logged last
	refusals   int
}

func newIdentityKeeper(cfg *config.Config, log *logging.Logger) *identityKeeper {
	k := &identityKeeper{cfg: cfg, log: log, id: cfg.Identity}
	switch {
	case k.id != nil && k.id.Stage == identity.StageRegistered:
		k.dropSecret()
	case cfg.AuthToken == "":
	case cfg.Reporting():
		// It refuses the server's offer, as every other command.
		log.Warn("this machine uses the shared secret, and in reporting mode it can't get off it by itself: run `compute-agent pair`")
	case k.id == nil && cfg.IdentityFile != "":
		id, err := identity.New(cfg.ClientID, cfg.ServerURL)
		if err == nil {
			err = id.Update(cfg.IdentityFile)
		}
		if err != nil {
			log.Error("this machine can't get a key of its own and goes on with the shared secret", "error", err)
			break
		}
		k.id = id
	}
	return k
}

// keys is what the transport asks before it connects, or nil when there will never be any.
func (k *identityKeeper) keys() func() *transport.Keys {
	if k.id == nil {
		return nil
	}
	return func() *transport.Keys {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.id.Stage == identity.StageNew {
			return nil
		}
		return &transport.Keys{Own: k.id.Key, Server: k.id.ServerKey, Confirmed: k.id.Stage == identity.StageRegistered}
	}
}

func (k *identityKeeper) sharedSecretPresent() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.secretLeft
}

// dropSecret takes the shared secret out of the config, which is no longer used.
func (k *identityKeeper) dropSecret() {
	left := false
	if k.cfg.AuthTokenFromEnv {
		left = true
		k.log.Error("the shared secret is still in the environment, though this machine has its own key: remove AUTH_TOKEN")
	}
	if k.cfg.Path != "" {
		if err := config.DropAuthToken(k.cfg.Path); err != nil {
			left = true
			k.log.Error("the shared secret couldn't be taken out of the config, though this machine has its own key: remove authToken",
				"file", k.cfg.Path, "error", err)
		}
	}
	k.mu.Lock()
	k.secretLeft = left
	k.mu.Unlock()
}

// offered answers the server's offer to register this machine's key.
func (k *identityKeeper) offered(offer transport.IdentityOffer) {
	k.mu.Lock()
	id := k.id
	k.mu.Unlock()
	if id == nil {
		k.log.Error("the control plane offers to register this machine's key, but it has none; see the error at the start")
		return
	}
	server, err := deviceauth.DecodeKey(offer.ServerKey)
	if err == nil && offer.Nonce == "" {
		err = errors.New("it has no nonce")
	}
	if err != nil {
		k.log.Error("the control plane's offer to register this machine's key is no good", "error", err)
		return
	}
	next := *id
	next.Name, next.ServerURL = k.cfg.ClientID, k.cfg.ServerURL
	next.Stage, next.ServerKey, next.OfferNonce = identity.StageOffered, server, offer.Nonce
	// Before the answer: once the server has it, the shared secret is no good any more.
	if err := next.Update(k.cfg.IdentityFile); err != nil {
		k.log.Error("this machine's key isn't registered, and it goes on with the shared secret", "error", err)
		return
	}
	k.set(&next)
	if err := k.emit("identity_register", map[string]string{
		"publicKey": deviceauth.EncodeKey(next.Public()),
		"sig":       deviceauth.SignMigration(next.Key, next.Name, offer.Nonce),
	}); err != nil {
		k.log.Error("couldn't answer the control plane's offer", "error", err)
	}
}

// accepted follows once the server has this machine's key.
func (k *identityKeeper) accepted(answer deviceauth.Registered) {
	k.mu.Lock()
	id := k.id
	k.mu.Unlock()
	if id == nil || id.Stage != identity.StageOffered {
		k.log.Error("the control plane accepted a key that wasn't sent")
		return
	}
	next, err := id.Accept(answer)
	if err == nil && !bytes.Equal(next.ServerKey, id.ServerKey) {
		err = errors.New("it names another server key than the offer")
	}
	if err != nil {
		k.log.Error("the control plane's answer to this machine's key is no good", "error", err)
		return
	}
	k.confirm(next)
	k.note(answer.State, "")
	k.reconnect()
}

// confirm goes over to the key for good.
func (k *identityKeeper) confirm(next *identity.Identity) {
	k.set(next)
	if err := next.Update(k.cfg.IdentityFile); err != nil {
		// What is stored is enough to find out again. Until it is, the config stays as it is.
		k.log.Error("couldn't store that this machine's key is registered; the shared secret stays in the config for now", "error", err)
		k.mu.Lock()
		k.secretLeft = k.cfg.AuthToken != ""
		k.mu.Unlock()
		return
	}
	k.log.Info("this machine uses its own key from now on, not the shared secret")
	k.dropSecret()
}

func (k *identityKeeper) set(id *identity.Identity) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.id = id
}

// welcomed follows each connection with the key.
func (k *identityKeeper) welcomed(said transport.DeviceState) {
	k.mu.Lock()
	id := k.id
	k.refusals = 0
	k.mu.Unlock()
	if id.Stage == identity.StageOffered {
		// The server had registered the key, and its answer was lost.
		next := *id
		next.Stage, next.OfferNonce = identity.StageRegistered, ""
		k.confirm(&next)
	}
	k.note(said.State, said.Scope)
}

func (k *identityKeeper) deviceState(said transport.DeviceState) { k.note(said.State, said.Scope) }

// refused follows when the server doesn't take the key.
func (k *identityKeeper) refused(revoked bool) {
	if revoked {
		k.note(deviceauth.StateRevoked, "")
		return
	}
	k.mu.Lock()
	k.refusals++
	often := k.refusals >= refusalsUntilUnknown
	k.mu.Unlock()
	if often {
		k.note(identity.StateUnknown, "")
	}
}

// note logs what the server says about this machine when it changes, and stores it.
func (k *identityKeeper) note(state, scope string) {
	k.mu.Lock()
	id, changed := k.id, k.logged != state+" "+scope
	k.logged = state + " " + scope
	k.mu.Unlock()
	if !changed {
		return
	}
	switch state {
	case deviceauth.StatePending:
		number := id.CheckNumber()
		if number == "" {
			// Lost with the server's answer. Never make one up from anything else.
			number = "unknown: compare the fingerprint instead"
		}
		k.log.Warn("this machine waits for an administrator to approve it in the dashboard; until then it only sends metrics",
			"clientId", id.Name, "checkNumber", number, "fingerprint", deviceauth.Fingerprint(id.Public()))
	case deviceauth.StateApproved:
		k.log.Info("an administrator approved this machine", "clientId", id.Name, "scope", scope)
	case deviceauth.StateRevoked:
		k.log.Error("an administrator revoked this machine; it tries again only now and then", "clientId", id.Name)
	case identity.StateUnknown:
		k.log.Error("the control plane doesn't accept this machine's key; if it was removed there, run `compute-agent pair` with --replace",
			"clientId", id.Name)
	default:
		k.log.Error("the control plane says something about this machine that this agent doesn't know", "state", state)
		return
	}
	path := identity.StatePath(k.cfg.IdentityFile)
	if was, err := identity.LoadState(path); err == nil && was.Name == id.Name && was.State == state && was.Scope == scope {
		return
	}
	if err := (identity.State{Name: id.Name, State: state, Scope: scope, At: time.Now().UnixMilli()}).Save(path, k.cfg.IdentityFile); err != nil {
		k.log.Error("couldn't store the machine's state", "file", path, "error", err)
	}
}
