package admin

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aead.dev/minisign"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/testutil"
)

// A non-empty allowlist that does NOT match our test binary, so the only way a
// command is permitted is via a valid signature (an empty allowlist means
// allow-all, which would mask what we're testing).
var unrelatedAllowlist = []string{"git status"}

func testRunner(t *testing.T, signers []string, strict bool) *Runner {
	t.Helper()
	log, err := logging.New(logging.Options{Level: "error"})
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = unrelatedAllowlist
	cfg.Admin.TrustedSigners = signers
	cfg.Admin.SignatureTrustStrict = strict
	cfg.Admin.MaxConcurrent = 1
	return mustRunner(t, cfg, log, ShellCallbacks{})
}

// writeSignedBinary drops a fake binary + its `<path>.minisig` in a temp dir,
// signed by priv, and returns the binary path.
func writeSignedBinary(t *testing.T, priv minisign.PrivateKey, contents []byte) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "rebase-indexer")
	if err := os.WriteFile(bin, contents, 0o755); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	sig := minisign.Sign(priv, contents)
	if err := os.WriteFile(bin+".minisig", sig, 0o644); err != nil {
		t.Fatalf("write sig: %v", err)
	}
	return bin
}

func pubText(t *testing.T, pub minisign.PublicKey) string {
	t.Helper()
	b, err := pub.MarshalText()
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	return string(b)
}

func TestSignedBinary_Permitted(t *testing.T) {
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	bin := writeSignedBinary(t, priv, []byte("indexer bytes"))
	r := testRunner(t, []string{pubText(t, pub)}, false)

	if r.isAllowed([]string{bin}) {
		t.Fatal("precondition: binary should NOT be allowlisted")
	}
	if !r.permitted([]string{bin, "index", "/srv/app"}) {
		t.Error("a validly-signed binary should be permitted despite the allowlist")
	}
}

func TestSignedBinary_TamperedIsBlocked(t *testing.T) {
	pub, priv, _ := minisign.GenerateKey(rand.Reader)
	bin := writeSignedBinary(t, priv, []byte("original"))
	r := testRunner(t, []string{pubText(t, pub)}, false)

	if !r.permitted([]string{bin}) {
		t.Fatal("baseline: signed binary should be permitted")
	}
	// Overwrite the binary after signing — the size/mtime change must bust the
	// memo and the stale signature must fail.
	if err := os.WriteFile(bin, []byte("evil-payload-different-length"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r.permitted([]string{bin}) {
		t.Error("a tampered binary must be blocked (and the cache must re-verify)")
	}
}

func TestSignedBinary_UntrustedKeyIsBlocked(t *testing.T) {
	// Signed by one key, but the runner trusts a different key.
	_, priv, _ := minisign.GenerateKey(rand.Reader)
	otherPub, _, _ := minisign.GenerateKey(rand.Reader)
	bin := writeSignedBinary(t, priv, []byte("indexer"))
	r := testRunner(t, []string{pubText(t, otherPub)}, false)

	if r.permitted([]string{bin}) {
		t.Error("a signature from a non-pinned key must not be trusted")
	}
}

func TestSignedBinary_MissingSignatureIsBlocked(t *testing.T) {
	pub, _, _ := minisign.GenerateKey(rand.Reader)
	dir := t.TempDir()
	bin := filepath.Join(dir, "rebase-indexer")
	if err := os.WriteFile(bin, []byte("unsigned"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := testRunner(t, []string{pubText(t, pub)}, false)

	if r.permitted([]string{bin}) {
		t.Error("an unsigned binary must be blocked")
	}
}

func TestSignedBinary_StrictModeIgnoresSignature(t *testing.T) {
	pub, priv, _ := minisign.GenerateKey(rand.Reader)
	bin := writeSignedBinary(t, priv, []byte("indexer"))
	r := testRunner(t, []string{pubText(t, pub)}, true) // strict = true

	if r.permitted([]string{bin}) {
		t.Error("strict mode must ignore signatures and fall back to the allowlist")
	}
}

func TestSignedBinary_NoSignersConfigured(t *testing.T) {
	_, priv, _ := minisign.GenerateKey(rand.Reader)
	bin := writeSignedBinary(t, priv, []byte("indexer"))
	r := testRunner(t, nil, false) // no trusted signers

	if r.permitted([]string{bin}) {
		t.Error("with no trusted signers, a signed binary is not auto-trusted")
	}
}

func TestPermitted_AllowlistStillWorks(t *testing.T) {
	// A relative, allowlisted command never touches signature I/O and is permitted.
	r := testRunner(t, nil, false)
	if !r.permitted([]string{"git", "status"}) {
		t.Error("allowlisted commands must still be permitted")
	}
	if r.permitted([]string{"rm", "-rf", "/"}) {
		t.Error("non-allowlisted, unsigned commands must stay blocked")
	}
}

func TestParseTrustedSigners_AcceptsThePinnedReleaseKey(t *testing.T) {
	// The Crucible release signing key baked into pkg/config defaultConfig().
	// If this stops parsing, agents silently trust nothing — so guard it.
	log, _ := logging.New(logging.Options{Level: "error"})
	if keys, err := parseTrustedSigners([]string{config.ReleaseKey}, log); err != nil || len(keys) != 1 {
		t.Fatalf("the pinned release public key must parse; got %d keys, err %v", len(keys), err)
	}
}

func TestParseTrustedSigners_AcceptsThePrefix(t *testing.T) {
	pub, _, _ := minisign.GenerateKey(rand.Reader)
	keys, err := parseTrustedSigners([]string{"minisign:" + pubText(t, pub)}, nil)
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("keys = %v, err = %v; want the one prefixed key", keys, err)
	}
}

// A blank or malformed signer was skipped, leaving the host trusting fewer
// keys than its config lists. Now the runner is refused, naming the entry.
func TestNewRunner_RefusesAnUnreadableTrustedSigner(t *testing.T) {
	pub, _, _ := minisign.GenerateKey(rand.Reader)
	log, _ := logging.New(logging.Options{Level: "error"})
	for _, tc := range []struct {
		signers []string
		want    string
	}{
		{[]string{pubText(t, pub), "not-a-key"}, "admin.trustedSigners[1] is not a minisign public key"},
		{[]string{"   "}, "admin.trustedSigners[0] is not a minisign public key: it is empty"},
	} {
		cfg := testutil.Config(t)
		cfg.Admin.TrustedSigners = tc.signers
		if r, err := NewRunner(cfg, log, ShellCallbacks{}); err == nil || r != nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("NewRunner(signers %q) = %v, %v; want an error containing %q", tc.signers, r, err, tc.want)
		}
	}
}

// A revocation table the runner cannot read stops it, naming the entry; the
// key was left untrusted with only a log line before.
func TestNewRunner_RefusesAnUnreadableRevocationTable(t *testing.T) {
	pub, _, _ := minisign.GenerateKey(rand.Reader)
	revokeKeys(t, map[string]string{"not-a-key": ""})
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := testutil.Config(t)
	cfg.Admin.TrustedSigners = []string{pubText(t, pub)}
	if r, err := NewRunner(cfg, log, ShellCallbacks{}); err == nil || r != nil || !strings.Contains(err.Error(), "admin.trustedSigners[0]") {
		t.Fatalf("NewRunner = %v, %v; want an error naming admin.trustedSigners[0]", r, err)
	}
}

// revokeKeys makes table the revoked release keys for one test.
func revokeKeys(t *testing.T, table map[string]string) {
	t.Helper()
	old := config.RevokedReleaseKeys
	config.RevokedReleaseKeys = table
	t.Cleanup(func() { config.RevokedReleaseKeys = old })
}

func TestSignedBinary_RevokedKeyIsBlockedEvenWhenListed(t *testing.T) {
	oldPub, oldPriv, _ := minisign.GenerateKey(rand.Reader)
	newPub, newPriv, _ := minisign.GenerateKey(rand.Reader)
	revokeKeys(t, map[string]string{pubText(t, oldPub): pubText(t, newPub)})

	logFile := filepath.Join(t.TempDir(), "agent.log")
	log, err := logging.New(logging.Options{File: logFile, Level: "info"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Sync)
	// The config is built here, not loaded, so nothing migrated the list:
	// the runner itself has to refuse the revoked key.
	cfg := testutil.Config(t)
	cfg.Admin.Allowed = unrelatedAllowlist
	cfg.Admin.TrustedSigners = []string{"minisign:" + pubText(t, oldPub), pubText(t, newPub)}
	cfg.Admin.MaxConcurrent = 1
	r := mustRunner(t, cfg, log, ShellCallbacks{})

	if bin := writeSignedBinary(t, oldPriv, []byte("signed by the revoked key")); r.permitted([]string{bin}) {
		t.Error("a binary signed by a revoked release key must not be trusted")
	}
	if bin := writeSignedBinary(t, newPriv, []byte("signed by its successor")); !r.permitted([]string{bin}) {
		t.Error("a binary signed by the successor key should still be trusted")
	}
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := config.SignerKeyID(oldPub); !strings.Contains(string(data), want) {
		t.Errorf("log does not name the revoked key %s:\n%s", want, data)
	}
}

func TestSignedBinary_RevokedWithoutSuccessorIsBlocked(t *testing.T) {
	pub, priv, _ := minisign.GenerateKey(rand.Reader)
	revokeKeys(t, map[string]string{pubText(t, pub): ""})
	bin := writeSignedBinary(t, priv, []byte("indexer"))
	r := testRunner(t, []string{pubText(t, pub)}, false)
	if r.permitted([]string{bin}) {
		t.Error("a binary signed by a revoked release key must not be trusted")
	}
}
