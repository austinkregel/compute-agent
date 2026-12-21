package config

import (
	"fmt"
	"strings"

	"aead.dev/minisign"
)

// ReleaseKey is the Crucible release signing key, the default of
// admin.trustedSigners: a binary carrying a valid `<path>.minisig` from it runs
// regardless of the command allowlist (see pkg/admin signature trust). A config
// file that sets admin.trustedSigners, to any list or an empty one, replaces
// the default.
const ReleaseKey = "RWQ8+JuRPTjMJNiOAp15pQ5QoMbm5UNuK4ynl05hvL1ePrTLsWsPlinx"

// RevokedReleaseKeys maps each release signing key that must no longer be
// trusted to the key that replaced it, or to "" where none did. Whatever a
// config file lists, the agent never trusts a key in here, and migrating the
// file swaps such a key for its successor (or drops it). Keys are minisign
// public keys as admin.trustedSigners spells them, compared by the key they
// decode to.
//
// To rotate the release key: make the new key ReleaseKey, and add
// old → new here. To revoke it without a replacement, add old → "".
var RevokedReleaseKeys = map[string]string{}

// SignerKeyID is how minisign names a public key: its key ID in upper-case hex.
func SignerKeyID(pk minisign.PublicKey) string {
	return fmt.Sprintf("%016X", pk.ID())
}

// ParseSigner decodes an admin.trustedSigners entry: a minisign public key,
// optionally prefixed "minisign:". ok is false for a blank entry.
func ParseSigner(entry string) (pk minisign.PublicKey, ok bool, err error) {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(entry), "minisign:"))
	if s == "" {
		return pk, false, nil
	}
	if err := pk.UnmarshalText([]byte(s)); err != nil {
		return pk, false, err
	}
	return pk, true, nil
}

// RevokedSigner reports whether pk is in RevokedReleaseKeys, and if so the key
// that finally replaced it: a successor that was itself revoked is followed to
// its own. successor is "" where the chain ends in a revocation without
// replacement.
func RevokedSigner(pk minisign.PublicKey) (successor string, revoked bool, err error) {
	current := pk
	seen := map[string]bool{}
	for {
		next, found, err := revokedEntry(current)
		if err != nil {
			return "", false, err
		}
		if !found {
			if !revoked {
				return "", false, nil
			}
			return successor, true, nil
		}
		revoked = true
		successor = next
		if next == "" {
			return "", true, nil
		}
		if seen[current.String()] {
			return "", false, fmt.Errorf("RevokedReleaseKeys loops at key %s", SignerKeyID(current))
		}
		seen[current.String()] = true
		nextKey, ok, err := ParseSigner(next)
		if err != nil || !ok {
			return "", false, fmt.Errorf("RevokedReleaseKeys: the successor of %s is not a public key: %v", SignerKeyID(current), err)
		}
		current = nextKey
	}
}

// revokedEntry looks pk up in RevokedReleaseKeys.
func revokedEntry(pk minisign.PublicKey) (successor string, found bool, err error) {
	for old, next := range RevokedReleaseKeys {
		oldKey, ok, err := ParseSigner(old)
		if err != nil || !ok {
			return "", false, fmt.Errorf("RevokedReleaseKeys: %q is not a public key: %v", old, err)
		}
		if oldKey.Equal(pk) {
			return next, true, nil
		}
	}
	return "", false, nil
}

// rotateRevokedSigners replaces each revoked key in signers by its successor,
// or drops it where there is none. A successor already listed is not listed
// twice. Every other entry, malformed ones included, stays as it is written.
// changed reports whether anything was replaced or dropped.
func rotateRevokedSigners(signers []string) (rotated []string, changed bool, err error) {
	if signers == nil {
		return nil, false, nil
	}
	rotated = make([]string, 0, len(signers))
	var listed []minisign.PublicKey
	has := func(pk minisign.PublicKey) bool {
		for _, k := range listed {
			if k.Equal(pk) {
				return true
			}
		}
		return false
	}
	// Keys that stay, so that a successor already in the list is not added
	// again wherever it appears.
	for _, entry := range signers {
		pk, ok, perr := ParseSigner(entry)
		if perr != nil || !ok {
			continue
		}
		if _, revoked, err := RevokedSigner(pk); err != nil {
			return nil, false, err
		} else if !revoked {
			listed = append(listed, pk)
		}
	}
	for _, entry := range signers {
		pk, ok, perr := ParseSigner(entry)
		if perr != nil || !ok {
			rotated = append(rotated, entry)
			continue
		}
		successor, revoked, _ := RevokedSigner(pk)
		if !revoked {
			rotated = append(rotated, entry)
			continue
		}
		changed = true
		if successor == "" {
			continue
		}
		next, _, _ := ParseSigner(successor)
		if has(next) {
			continue
		}
		listed = append(listed, next)
		rotated = append(rotated, successor)
	}
	return rotated, changed, nil
}
