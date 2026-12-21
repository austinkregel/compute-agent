package config

import (
	"crypto/rand"
	"reflect"
	"slices"
	"strings"
	"testing"

	"aead.dev/minisign"
)

func newKey(t *testing.T) string {
	t.Helper()
	pub, _, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The one-line form admin.trustedSigners holds.
	return pub.String()
}

// revokeKeys makes table the revoked release keys for one test.
func revokeKeys(t *testing.T, table map[string]string) {
	t.Helper()
	old := RevokedReleaseKeys
	RevokedReleaseKeys = table
	t.Cleanup(func() { RevokedReleaseKeys = old })
}

// signersConfig is minimalConfig with admin.trustedSigners set to the JSON list.
func signersConfig(list string) string {
	return `{"clientId": "c", "serverUrl": "https://example.com", "authToken": "file-token",
		"admin": {"trustedSigners": ` + list + `}}`
}

func fileSigners(t *testing.T, path string) any {
	t.Helper()
	v, ok := lookup(readJSON(t, path), "admin.trustedSigners")
	if !ok {
		t.Fatalf("admin.trustedSigners is not in the file:\n%s", mustRead(t, path))
	}
	return v
}

func TestShippedRevokedReleaseKeys_AreWellFormed(t *testing.T) {
	for old, next := range RevokedReleaseKeys {
		pk, ok, err := ParseSigner(old)
		if err != nil || !ok {
			t.Fatalf("revoked key %q does not parse: %v", old, err)
		}
		if next != "" {
			if _, ok, err := ParseSigner(next); err != nil || !ok {
				t.Fatalf("successor %q of %s does not parse: %v", next, SignerKeyID(pk), err)
			}
		}
		if _, _, err := RevokedSigner(pk); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range defaultConfig().Admin.TrustedSigners {
		pk, ok, err := ParseSigner(entry)
		if err != nil || !ok {
			t.Fatalf("default trusted signer %q does not parse: %v", entry, err)
		}
		if _, revoked, err := RevokedSigner(pk); err != nil || revoked {
			t.Fatalf("default trusted signer %s is revoked (err %v); make its successor the default", SignerKeyID(pk), err)
		}
	}
}

func TestLoadAndMigrate_RotatesRevokedReleaseKey(t *testing.T) {
	clearConfigEnv(t)
	oldKey, newKey, other := newKey(t), newKey(t), newKey(t)
	revokeKeys(t, map[string]string{oldKey: newKey})
	path := writeConfigFile(t, signersConfig(`["minisign:`+oldKey+`", "`+other+`"]`), 0o600)

	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.Err != nil || !m.Rewritten {
		t.Fatalf("expected a rewrite, got Rewritten=%v Err=%v", m.Rewritten, m.Err)
	}
	if !slices.Contains(m.Changed, "admin.trustedSigners") {
		t.Errorf("Changed = %v, want admin.trustedSigners in it", m.Changed)
	}
	want := []string{newKey, other}
	if !reflect.DeepEqual(cfg.Admin.TrustedSigners, want) {
		t.Errorf("in memory: %v, want %v", cfg.Admin.TrustedSigners, want)
	}
	if got := fileSigners(t, path); !reflect.DeepEqual(got, []any{newKey, other}) {
		t.Errorf("in the file: %v, want %v", got, want)
	}
}

func TestLoadAndMigrate_RevokedKeyWithoutSuccessorIsRemoved(t *testing.T) {
	clearConfigEnv(t)
	oldKey, other := newKey(t), newKey(t)
	revokeKeys(t, map[string]string{oldKey: ""})
	path := writeConfigFile(t, signersConfig(`["`+oldKey+`", "`+other+`"]`), 0o600)

	cfg, m, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(m.Changed, "admin.trustedSigners") || !m.Rewritten {
		t.Errorf("Changed = %v, Rewritten = %v", m.Changed, m.Rewritten)
	}
	if !reflect.DeepEqual(cfg.Admin.TrustedSigners, []string{other}) {
		t.Errorf("in memory: %v", cfg.Admin.TrustedSigners)
	}
	if got := fileSigners(t, path); !reflect.DeepEqual(got, []any{other}) {
		t.Errorf("in the file: %v", got)
	}
}

func TestLoadAndMigrate_RevokedOnlyKeyLeavesAnEmptyList(t *testing.T) {
	clearConfigEnv(t)
	oldKey := newKey(t)
	revokeKeys(t, map[string]string{oldKey: ""})
	path := writeConfigFile(t, signersConfig(`["`+oldKey+`"]`), 0o600)

	cfg, _, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Admin.TrustedSigners == nil || len(cfg.Admin.TrustedSigners) != 0 {
		t.Errorf("in memory: %#v, want an empty list", cfg.Admin.TrustedSigners)
	}
	// Empty, not absent: absent would bring the default back on the next load.
	if got := fileSigners(t, path); !reflect.DeepEqual(got, []any{}) {
		t.Errorf("in the file: %#v, want []", got)
	}
	again, _, err := LoadAndMigrate(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Admin.TrustedSigners) != 0 {
		t.Errorf("the next load trusts %v", again.Admin.TrustedSigners)
	}
}

// A signer the runner could not read is refused at load, naming it, and the
// file is left as written; it used to load and be dropped at run time.
func TestLoadAndMigrate_RefusesAMalformedSigner(t *testing.T) {
	clearConfigEnv(t)
	path := writeConfigFile(t, signersConfig(`["not-a-key"]`), 0o600)
	before := string(mustRead(t, path))
	_, m, err := LoadAndMigrate(path)
	if err == nil || !strings.Contains(err.Error(), "admin.trustedSigners[0]") {
		t.Fatalf("err = %v, want one naming admin.trustedSigners[0]", err)
	}
	if m.Rewritten || string(mustRead(t, path)) != before {
		t.Error("a refused config was rewritten")
	}
}

func TestLoadAndMigrate_LeavesOperatorSignersAlone(t *testing.T) {
	oldKey, newKey, other := newKey(t), newKey(t), newKey(t)
	for name, list := range map[string]string{
		"own key": `["minisign:` + other + `"]`,
		"empty":   `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			clearConfigEnv(t)
			revokeKeys(t, map[string]string{oldKey: newKey})
			path := writeConfigFile(t, signersConfig(list), 0o600)
			before := fileSigners(t, path)

			cfg, m, err := LoadAndMigrate(path)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(m.Changed, "admin.trustedSigners") {
				t.Errorf("Changed = %v", m.Changed)
			}
			if got := fileSigners(t, path); !reflect.DeepEqual(got, before) {
				t.Errorf("in the file: %#v, want %#v", got, before)
			}
			var inMemory []any
			for _, s := range cfg.Admin.TrustedSigners {
				inMemory = append(inMemory, s)
			}
			if inMemory == nil {
				inMemory = []any{}
			}
			if !reflect.DeepEqual(inMemory, before) {
				t.Errorf("in memory: %#v, want %#v", cfg.Admin.TrustedSigners, before)
			}
		})
	}
}

func TestRotateRevokedSigners_NoDuplicates(t *testing.T) {
	old1, old2, newKey, other := newKey(t), newKey(t), newKey(t), newKey(t)
	revokeKeys(t, map[string]string{old1: newKey, old2: newKey})
	for name, tc := range map[string]struct{ in, want []string }{
		"successor listed after":     {[]string{old1, other, newKey}, []string{other, newKey}},
		"successor listed before":    {[]string{newKey, old1}, []string{newKey}},
		"successor with prefix":      {[]string{old1, "minisign:" + newKey}, []string{"minisign:" + newKey}},
		"two revoked, one successor": {[]string{old1, old2, other}, []string{newKey, other}},
	} {
		t.Run(name, func(t *testing.T) {
			got, changed, err := rotateRevokedSigners(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if !changed || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v (changed %v), want %v", got, changed, tc.want)
			}
		})
	}
}

func TestRotateRevokedSigners_FollowsASuccessorThatWasRevokedToo(t *testing.T) {
	first, second, third := newKey(t), newKey(t), newKey(t)
	revokeKeys(t, map[string]string{first: second, second: third})
	got, _, err := rotateRevokedSigners([]string{first})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{third}) {
		t.Errorf("got %v, want the last successor", got)
	}
}

func TestLoad_FailsOnABrokenRevocationTable(t *testing.T) {
	clearConfigEnv(t)
	a, b := newKey(t), newKey(t)
	for name, table := range map[string]map[string]string{
		"malformed key":       {"not-a-key": ""},
		"malformed successor": {a: "not-a-key"},
		"loop":                {a: b, b: a},
	} {
		t.Run(name, func(t *testing.T) {
			revokeKeys(t, table)
			path := writeConfigFile(t, signersConfig(`["`+a+`"]`), 0o600)
			if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "RevokedReleaseKeys") {
				t.Fatalf("err = %v, want one naming RevokedReleaseKeys", err)
			}
		})
	}
}
