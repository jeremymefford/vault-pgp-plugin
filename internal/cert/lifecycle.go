package cert

import (
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// RevokeIdentity signs a certification revocation over an exact user ID.
func RevokeIdentity(e *pgp.Entity, id string) error {
	c, err := mutation(e)
	if err != nil {
		return err
	}
	target, ok := e.Identities[id]
	if !ok {
		return errors.New("unknown user ID")
	}
	if _, err = target.Verify(c.Now(), c); err != nil {
		return err
	}
	if !c.V6Keys {
		other := false
		for name, identity := range e.Identities {
			if name != id {
				if _, err := identity.Verify(c.Now(), c); err == nil {
					other = true
					break
				}
			}
		}
		if !other {
			return errors.New("v4 requires a remaining valid identity")
		}
	}
	key := e.PrimaryKey
	reason := packet.UserIDNotValid
	sig := &packet.Signature{
		Version: key.Version, SigType: packet.SigTypeCertificationRevocation,
		PubKeyAlgo: key.PubKeyAlgo, Hash: c.Hash(), CreationTime: c.Now(),
		IssuerKeyId: &key.KeyId, RevocationReason: &reason,
	}
	if err = sig.SignUserId(id, key, e.PrivateKey, c); err != nil {
		return err
	}
	target.Revocations = append(target.Revocations, packet.NewVerifiableSig(sig))
	return nil
}

// Expire sets the lifetime in seconds from primary key creation. A zero
// lifetime removes expiration. Historical and revoked bindings stay intact.
func Expire(e *pgp.Entity, lifetime uint32) error {
	c, err := mutation(e)
	if err != nil {
		return err
	}
	now := c.Now()
	if _, err = e.VerifyPrimaryKey(time.Time{}, c); err != nil {
		return err
	}
	expiry := e.PrimaryKey.CreationTime.Unix() + int64(lifetime)
	if lifetime != 0 && expiry <= now.Unix() {
		return errors.New("expiry must be in the future")
	}
	// Use zero time so an expired key can be renewed. Selection still checks
	// cryptographic validity and revocations.
	signing, _ := e.SigningKey(time.Time{}, c)
	encryption, _ := e.EncryptionKey(time.Time{}, c)
	for _, key := range []pgp.Key{signing, encryption} {
		if key.PublicKey == nil || key.IsPrimary() {
			continue
		}
		var seconds uint32
		if lifetime != 0 {
			delta := expiry - key.PublicKey.CreationTime.Unix()
			if delta <= 0 || delta > math.MaxUint32 {
				return errors.New("expiry outside subkey lifetime range")
			}
			seconds = uint32(delta)
		}
		sig := key.SelfSignature
		if err = renew(sig, seconds, now, c); err != nil {
			return err
		}
		if err = sig.SignKey(key.PublicKey, e.PrivateKey, c); err != nil {
			return err
		}
	}
	if len(e.DirectSignatures) > 0 {
		sig, err := e.LatestValidDirectSignature(time.Time{}, c)
		if err != nil {
			return err
		}
		if err = renew(sig, lifetime, now, c); err != nil {
			return err
		}
		if err = sig.SignDirectKeyBinding(e.PrimaryKey, e.PrivateKey, c); err != nil {
			return err
		}
	}
	if !c.V6Keys {
		for _, id := range e.Identities {
			sig, err := id.Verify(time.Time{}, c)
			if err != nil {
				continue
			}
			if err = renew(sig, lifetime, now, c); err != nil {
				return err
			}
			if err = sig.SignUserId(id.Name, e.PrimaryKey, e.PrivateKey, c); err != nil {
				return err
			}
		}
	}
	return nil
}

func renew(sig *packet.Signature, lifetime uint32, now time.Time, c *packet.Config) error {
	if sig.CreationTime.After(now) {
		return errors.New("cannot renew a future signature")
	}
	sig.KeyLifetimeSecs = &lifetime
	sig.CreationTime = now
	if sig.Version == 6 {
		salt, err := packet.SignatureSaltForHash(sig.Hash, c.Random())
		if err != nil {
			return err
		}
		return sig.SetSalt(salt)
	}
	return nil
}

// ExpireSubkey sets a lifetime relative to this subkey's creation. The
// primary signs a new binding over the existing public key and cross-signature.
func ExpireSubkey(e *pgp.Entity, fingerprint string, lifetime uint32) error {
	c, err := mutation(e)
	if err != nil {
		return err
	}
	now := c.Now()
	if _, err = e.VerifyPrimaryKey(now, c); err != nil {
		return err
	}
	for i := range e.Subkeys {
		sub := &e.Subkeys[i]
		if !strings.EqualFold(fingerprint, hex.EncodeToString(sub.PublicKey.Fingerprint)) {
			continue
		}
		if lifetime != 0 && sub.PublicKey.CreationTime.Unix()+int64(lifetime) <= now.Unix() {
			return errors.New("subkey expiry must be in the future")
		}
		sig, err := sub.Verify(time.Time{}, c)
		if err != nil {
			return err
		}
		if err = renew(sig, lifetime, now, c); err != nil {
			return err
		}
		return sig.SignKey(sub.PublicKey, e.PrivateKey, c)
	}
	return errors.New("unknown subkey fingerprint")
}
