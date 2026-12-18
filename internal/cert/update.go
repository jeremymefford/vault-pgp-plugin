package cert

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

var errRollback = errors.New("public update is incomplete, stale or conflicts with signed certificate state")

// Update accepts a fully self-signed public snapshot. A refresh may add
// components or replace their signatures, but may not drop a component or
// supersede its revocation. The caller's entity is left unchanged.
func Update(current *pgp.Entity, raw []byte) (*pgp.Entity, error) {
	if current.PrivateKey != nil {
		return nil, errors.New("public updates require a public-only certificate")
	}
	next, err := Parse(raw, false, nil)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(current.PrimaryKey.Fingerprint, next.PrimaryKey.Fingerprint) {
		return nil, errors.New("primary fingerprint mismatch")
	}

	key := next.PrimaryKey
	now := time.Now()
	if !advances(current.DirectSignatures, next.DirectSignatures, key, now) {
		return nil, errRollback
	}
	if err = carry(&next.Revocations, current.Revocations, key, now); err != nil {
		return nil, err
	}
	for name := range current.Identities {
		if next.Identities[name] == nil {
			return nil, errRollback
		}
	}
	for name, id := range next.Identities {
		old := current.Identities[name]
		if old == nil {
			old = &pgp.Identity{}
		}
		if !advances(old.SelfCertifications, id.SelfCertifications, key, now) {
			return nil, errRollback
		}
		if err = carry(&id.Revocations, old.Revocations, key, now); err != nil {
			return nil, err
		}
		if len(id.Revocations) > 0 {
			sig, err := id.LatestValidSelfCertification(now, nil)
			if err != nil || !id.Revoked(sig, now, nil) {
				return nil, errRollback
			}
		}
	}

	// The order of equal-time bindings determines selection. Preserve the
	// relative order of existing subkeys even when new ones are inserted.
	existing := make(map[string]int)
	for i, sub := range current.Subkeys {
		existing[string(sub.PublicKey.Fingerprint)] = i
	}
	matched := 0
	for i := range next.Subkeys {
		sub := &next.Subkeys[i]
		old := &pgp.Subkey{}
		if idx, ok := existing[string(sub.PublicKey.Fingerprint)]; ok {
			if idx != matched {
				return nil, errRollback
			}
			old = &current.Subkeys[idx]
			matched++
		}
		if !advances(old.Bindings, sub.Bindings, key, now) {
			return nil, errRollback
		}
		if err = carry(&sub.Revocations, old.Revocations, key, now); err != nil {
			return nil, err
		}
		sig, err := sub.LatestValidBindingSignature(now, nil)
		if err != nil || sig.CreationTime.Before(sub.PublicKey.CreationTime) || len(sub.Revocations) > 0 && !sub.Revoked(sig, now) {
			return nil, errRollback
		}
	}
	if matched != len(current.Subkeys) {
		return nil, errRollback
	}

	// Recheck the merged packet count and return independent signature caches.
	encoded, err := Serialize(next, false)
	if err != nil {
		return nil, err
	}
	return Parse(encoded, false, nil)
}

func signatureDigest(sig *packet.Signature) ([32]byte, error) {
	var b bytes.Buffer
	if err := sig.Serialize(&b); err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b.Bytes()), nil
}

// Per-component timestamps are the only ordering authenticated by OpenPGP.
// An equal timestamp must refer to the very same signature.
func advances(old, next []*packet.VerifiableSignature, key *packet.PublicKey, now time.Time) bool {
	known := make(map[int64][32]byte)
	var latest time.Time
	for _, group := range [][]*packet.VerifiableSignature{old, next} {
		var maxTime time.Time
		for _, v := range group {
			sig := v.Packet
			if !validMetadata(sig, key, now) {
				return false
			}
			digest, err := signatureDigest(sig)
			if err != nil {
				return false
			}
			stamp := sig.CreationTime.Unix()
			if prior, ok := known[stamp]; ok {
				if digest != prior {
					return false
				}
			} else if !sig.CreationTime.After(latest) {
				return false
			}
			known[stamp] = digest
			if sig.CreationTime.After(maxTime) {
				maxTime = sig.CreationTime
			}
		}
		if maxTime.Before(latest) {
			return false
		}
		latest = maxTime
	}
	return true
}

func carry(next *[]*packet.VerifiableSignature, old []*packet.VerifiableSignature, key *packet.PublicKey, now time.Time) error {
	seen := make(map[[32]byte]bool)
	for i, group := range [][]*packet.VerifiableSignature{*next, old} {
		for _, v := range group {
			if !validMetadata(v.Packet, key, now) {
				return errRollback
			}
			digest, err := signatureDigest(v.Packet)
			if err != nil {
				return err
			}
			if !seen[digest] && i == 1 {
				*next = append(*next, packet.NewVerifiableSig(v.Packet))
			}
			seen[digest] = true
		}
	}
	return nil
}
