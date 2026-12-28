package deviceauth

import (
	"crypto/ed25519"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

func TestRegistration(t *testing.T) {
	public, private := newKey(t)
	now := time.UnixMilli(1_798_000_000_000)
	good, err := NewRegistration(private, "attic-pc", "abcde-fghjk", now)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := good.Verify(now.Add(time.Minute)); err != nil || !key.Equal(public) {
		t.Fatalf("a good one: %v, %v", key, err)
	}
	other, _ := newKey(t)
	for name, c := range map[string]struct {
		change func(*Registration)
		at     time.Time
		want   error
	}{
		"another name":  {func(r *Registration) { r.Name = "cellar-pc" }, now, ErrBadSignature},
		"another code":  {func(r *Registration) { r.Code = "ABCDEFGHJ0" }, now, ErrBadSignature},
		"another key":   {func(r *Registration) { r.PublicKey = EncodeKey(other) }, now, ErrBadSignature},
		"another time":  {func(r *Registration) { r.Ts++ }, now, ErrBadSignature},
		"no signature":  {func(r *Registration) { r.Signature = "" }, now, ErrBadSignature},
		"a short key":   {func(r *Registration) { r.PublicKey = "AAAA" }, now, ErrBadKey},
		"a path":        {func(r *Registration) { r.Name = "../x" }, now, ErrBadName},
		"too late":      {func(*Registration) {}, now.Add(MaxClockSkew + time.Second), ErrStale},
		"in the future": {func(*Registration) {}, now.Add(-MaxClockSkew - time.Second), ErrStale},
	} {
		bad := good
		c.change(&bad)
		if _, err := bad.Verify(c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestSession(t *testing.T) {
	machine, machineKey := newKey(t)
	server, serverKey := newKey(t)
	stranger, strangerKey := newKey(t)
	s := Session{Name: "attic-pc", ServerNonce: "aa", AgentNonce: "bb"}
	others := []Session{
		{Name: "cellar-pc", ServerNonce: "aa", AgentNonce: "bb"},
		{Name: "attic-pc", ServerNonce: "ab", AgentNonce: "bb"},
		{Name: "attic-pc", ServerNonce: "aa", AgentNonce: "ba"},
		// The same letters, cut elsewhere
		{Name: "attic-pc", ServerNonce: "aab", AgentNonce: "b"},
	}

	proof := s.SignConnect(machineKey, server)
	if err := s.VerifyConnect(machine, proof, server); err != nil {
		t.Fatal(err)
	}
	welcome := s.SignWelcome(serverKey, StateApproved, ScopeFull)
	if err := s.VerifyWelcome(server, welcome, StateApproved, ScopeFull); err != nil {
		t.Fatal(err)
	}
	for _, other := range others {
		if other.VerifyConnect(machine, proof, server) == nil || other.VerifyWelcome(server, welcome, StateApproved, ScopeFull) == nil {
			t.Errorf("a signature is good for %+v too", other)
		}
	}
	if s.VerifyConnect(machine, proof, stranger) == nil {
		t.Error("the machine's proof is good for another server")
	}
	if s.VerifyConnect(machine, s.SignConnect(strangerKey, server), server) == nil {
		t.Error("another key's proof was taken")
	}
	if s.VerifyWelcome(server, s.SignWelcome(strangerKey, StateApproved, ScopeFull), StateApproved, ScopeFull) == nil {
		t.Error("another server's welcome was taken")
	}
	if s.VerifyWelcome(server, welcome, StatePending, ScopeFull) == nil || s.VerifyWelcome(server, welcome, StateApproved, ScopeReporting) == nil {
		t.Error("the state and the scope aren't covered")
	}
	if s.VerifyConnect(machine, welcome, server) == nil {
		t.Error("a signature for one purpose is good for another")
	}
}

func TestMigration(t *testing.T) {
	machine, key := newKey(t)
	signature := SignMigration(key, "attic-pc", "aa")
	if err := VerifyMigration(machine, signature, "attic-pc", "aa"); err != nil {
		t.Fatal(err)
	}
	if VerifyMigration(machine, signature, "attic-pc", "ab") == nil || VerifyMigration(machine, signature, "cellar-pc", "aa") == nil {
		t.Error("it is good for another name or offer")
	}
}

func TestCheckNumber(t *testing.T) {
	machine, _ := newKey(t)
	server, _ := newKey(t)
	number := CheckNumber(machine, server, "aa")
	if !regexp.MustCompile(`^\d{3}-\d{3}$`).MatchString(number) {
		t.Errorf("%q", number)
	}
	if number != CheckNumber(machine, server, "aa") {
		t.Error("it isn't the same twice")
	}
}

func TestCodes(t *testing.T) {
	code, err := NewCode()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`).MatchString(code) {
		t.Errorf("%q", code)
	}
	plain, err := NormalizeCode(code)
	if err != nil || plain != strings.ReplaceAll(code, "-", "") {
		t.Errorf("%q, %v", plain, err)
	}
	if got, err := NormalizeCode(" abc de-fgOiL "); err != nil || got != "ABCDEFG011" {
		t.Errorf("%q, %v", got, err)
	}
	for _, bad := range []string{"", "ABCDE", "ABCDE-FGHJKM", "ABCDE-FGHJU", "ABCDE/FGHJK"} {
		if _, err := NormalizeCode(bad); !errors.Is(err, ErrBadCode) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
