package cmdsig

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestKeySigner(t *testing.T) {
	server, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	stranger, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := NewKeySigner(key, "session-a")
	env, err := signer.Sign("shell_start", map[string]any{"session": "s", "_actor": "somebody"})
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]*Verifier{
		"another session": NewKeyVerifier(server, "session-b"),
		"another server":  NewKeyVerifier(stranger, "session-a"),
		"no key":          NewKeyVerifier(nil, "session-a"),
		"a shared secret": NewVerifier([]byte("session-a")),
	} {
		if err := v.Verify(env); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	changed := *env
	changed.Event = "admin_run"
	v := NewKeyVerifier(server, "session-a")
	if err := v.Verify(&changed); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("another event: %v", err)
	}
	if err := v.Verify(env); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(env); !errors.Is(err, ErrReplayDetected) {
		t.Errorf("a second time: %v", err)
	}
}
