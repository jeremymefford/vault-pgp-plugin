// Package cert manages transferable OpenPGP certificates.
package cert

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	_ "crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

type suite struct {
	version       int
	sign, encrypt packet.PublicKeyAlgorithm
}

var suites = map[string]suite{
	"pqc-hybrid": {6, packet.PubKeyAlgoMldsa65Ed25519, packet.PubKeyAlgoMlkem768X25519},
	"pqc-high":   {6, packet.PubKeyAlgoMldsa87Ed448, packet.PubKeyAlgoMlkem1024X448},
	"gnupg":      {4, packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoECDH},
	"legacy-rsa": {4, packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSA},
}

func config(profile string, bits int, lifetime uint32) (*packet.Config, error) {
	s, ok := suites[profile]
	if !ok {
		return nil, errors.New("unsupported key profile")
	}
	if profile == "legacy-rsa" {
		if bits == 0 {
			bits = 4096
		}
		if bits != 3072 && bits != 4096 {
			return nil, errors.New("RSA requires 3072 or 4096 bits")
		}
	} else if bits != 0 {
		return nil, errors.New("RSA bits only apply to legacy-rsa")
	}
	c := &packet.Config{Algorithm: s.sign, RSABits: bits, DefaultHash: crypto.SHA512, DefaultCipher: packet.CipherAES256, V6Keys: s.version == 6, KeyLifetimeSecs: lifetime}
	if c.V6Keys {
		c.AEADConfig = &packet.AEADConfig{DefaultMode: packet.AEADModeGCM}
	}
	return c, nil
}

func rsaBits(k *packet.PublicKey) int {
	if pub, ok := k.PublicKey.(*rsa.PublicKey); ok {
		return pub.N.BitLen()
	}
	return 0
}

// Profile requires every component to belong to the same algorithm suite.
func Profile(e *pgp.Entity) (string, error) {
	for name, s := range suites {
		if e.PrimaryKey.Version != s.version || e.PrimaryKey.PubKeyAlgo != s.sign {
			continue
		}
		bits := rsaBits(e.PrimaryKey)
		if _, err := config(name, bits, 0); err != nil {
			return "", err
		}
		keys := []*packet.PublicKey{e.PrimaryKey}
		for _, sub := range e.Subkeys {
			keys = append(keys, sub.PublicKey)
		}
		seen := make(map[uint64]bool)
		for _, k := range keys {
			if seen[k.KeyId] {
				return "", errors.New("duplicate key ID")
			}
			seen[k.KeyId] = true
			if k.Version != s.version || (k.PubKeyAlgo != s.sign && k.PubKeyAlgo != s.encrypt) || rsaBits(k) != bits {
				return "", errors.New("inconsistent key profile")
			}
			if name == "gnupg" {
				curve, err := k.Curve()
				if err != nil || curve != packet.Curve25519 {
					return "", errors.New("expected Curve25519")
				}
			}
		}
		return name, nil
	}
	return "", errors.New("unsupported primary key")
}

// Generate creates a certification-only primary and two single-purpose subkeys.
func Generate(profile, name, email string, bits int, lifetime uint32) (*pgp.Entity, error) {
	return GenerateWithSubkeyLifetime(profile, name, email, bits, lifetime, lifetime)
}

// GenerateWithSubkeyLifetime sets independent primary and subkey lifetimes.
func GenerateWithSubkeyLifetime(profile, name, email string, bits int, lifetime, subkeyLifetime uint32) (*pgp.Entity, error) {
	c, err := config(profile, bits, lifetime)
	if err != nil {
		return nil, err
	}
	e, err := pgp.NewEntity(name, "", email, c)
	if err != nil {
		return nil, err
	}
	// NewEntity defaults to a dual-use primary. Re-sign its key flags.
	if c.V6Keys {
		sig := e.DirectSignatures[0].Packet
		sig.FlagSign = false
		err = sig.SignDirectKeyBinding(e.PrimaryKey, e.PrivateKey, c)
	} else {
		for _, id := range e.Identities {
			err = certify(id, c)
		}
	}
	if err != nil {
		return nil, err
	}
	c.KeyLifetimeSecs = subkeyLifetime
	if subkeyLifetime != 0 {
		sub := &e.Subkeys[0]
		sig := sub.Bindings[0].Packet
		sig.KeyLifetimeSecs = &subkeyLifetime
		if err := sig.SignKey(sub.PublicKey, e.PrivateKey, c); err != nil {
			return nil, err
		}
	}
	if err := e.AddSigningSubkey(c); err != nil {
		return nil, err
	}
	return e, nil
}

func certify(id *pgp.Identity, c *packet.Config) error {
	sig := id.SelfCertifications[0].Packet
	sig.FlagSign = false
	return sig.SignUserId(id.Name, id.Primary.PrimaryKey, id.Primary.PrivateKey, c)
}

func mutation(e *pgp.Entity) (*packet.Config, error) {
	if e.PrivateKey == nil || e.PrivateKey.Dummy() || e.PrivateKey.Encrypted || e.PrivateKey.PrivateKey == nil {
		return nil, errors.New("unlocked private key required")
	}
	p, err := Profile(e)
	if err != nil {
		return nil, err
	}
	return config(p, rsaBits(e.PrimaryKey), 0)
}

// Rotate adds a fresh signing and encryption pair and retains earlier key material.
func Rotate(e *pgp.Entity, profile string, lifetime uint32) error {
	c, err := mutation(e)
	if err != nil {
		return err
	}
	if suites[profile].sign != c.Algorithm {
		return errors.New("rotation cannot change key profile")
	}
	return addSubkeys(e, c, lifetime, "encrypt", "sign")
}

// AddSubkey creates one dedicated subkey, preserving all prior bindings.
func AddSubkey(e *pgp.Entity, usage string, lifetime uint32) error {
	c, err := mutation(e)
	if err != nil {
		return err
	}
	return addSubkeys(e, c, lifetime, usage)
}

func addSubkeys(e *pgp.Entity, c *packet.Config, lifetime uint32, usages ...string) error {
	if _, err := e.VerifyPrimaryKey(time.Now(), c); err != nil {
		return err
	}
	c.KeyLifetimeSecs = lifetime
	n := len(e.Subkeys)
	for _, usage := range usages {
		var err error
		switch usage {
		case "sign":
			err = e.AddSigningSubkey(c)
		case "encrypt":
			err = e.AddEncryptionSubkey(c)
		default:
			err = errors.New("subkey usage must be sign or encrypt")
		}
		if err != nil {
			e.Subkeys = e.Subkeys[:n]
			return err
		}
	}
	// On equal timestamps go-crypto selects the first classical or last PQ key.
	if !c.V6Keys {
		e.Subkeys = append(e.Subkeys[n:len(e.Subkeys):len(e.Subkeys)], e.Subkeys[:n]...)
	}
	return nil
}

// AddIdentity certifies another user ID without extending the primary lifetime.
func AddIdentity(e *pgp.Entity, name, email string) error {
	c, err := mutation(e)
	if err != nil {
		return err
	}
	sig, err := e.VerifyPrimaryKey(time.Now(), c)
	if err != nil {
		return err
	}
	if sig.KeyLifetimeSecs != nil {
		c.KeyLifetimeSecs = *sig.KeyLifetimeSecs
	}
	if err = e.AddUserId(name, "", email, c); err != nil {
		return err
	}
	if !c.V6Keys {
		id := packet.NewUserId(name, "", email)
		return certify(e.Identities[id.Id], c)
	}
	return nil
}

// Revoke targets a full subkey fingerprint or the primary if the fingerprint is empty.
func Revoke(e *pgp.Entity, subFingerprint, reason string) error {
	c, err := mutation(e)
	if err != nil {
		return err
	}
	if subFingerprint == "" {
		return e.Revoke(packet.NoReason, reason, c)
	}
	for i, sub := range e.Subkeys {
		if strings.EqualFold(hex.EncodeToString(sub.PublicKey.Fingerprint), subFingerprint) {
			return e.Subkeys[i].Revoke(packet.NoReason, reason, c)
		}
	}
	return errors.New("unknown subkey fingerprint")
}

// Serialize exports a binary key without modifying any signatures.
func Serialize(e *pgp.Entity, secret bool) ([]byte, error) {
	var b bytes.Buffer
	var err error
	if secret {
		err = e.SerializePrivateWithoutSigning(&b, nil)
	} else {
		err = e.Serialize(&b)
	}
	if err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Armor exports only public certificate material.
func Armor(e *pgp.Entity) (string, error) {
	return publicArmor(e.PrimaryKey.Version, e.Serialize)
}

func publicArmor(version int, write func(io.Writer) error) (string, error) {
	var b strings.Builder
	w, err := armor.EncodeWithChecksumOption(&b, pgp.PublicKeyType, nil, version < 6)
	if err != nil {
		return "", err
	}
	if err = write(w); err != nil {
		return "", err
	}
	if err = w.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Load reads trusted binary output from Serialize. Use Parse for external input.
func Load(raw []byte) (*pgp.Entity, error) {
	return pgp.ReadEntity(packet.NewReader(bytes.NewReader(raw)))
}
