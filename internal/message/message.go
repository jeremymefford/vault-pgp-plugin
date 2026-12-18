// Package message handles bounded binary OpenPGP messages and detached signatures.
package message

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

const (
	maxPlaintext  = 4 << 20
	maxMessage    = 8 << 20
	maxRecipients = 32
)

var (
	errMessage   = errors.New("invalid or unsupported encrypted message")
	errSignature = errors.New("invalid or untrusted signature")
	errKey       = errors.New("key does not meet message policy")
	errSize      = errors.New("OpenPGP size limit exceeded")
)

type Result struct {
	VerifiedSigners   []string
	CipherBits        int
	Plaintext         []byte
	Signer, Recipient string
	Signed, Verified  bool
}

func config() *packet.Config {
	now := time.Now()
	limit := int64(maxMessage)
	return &packet.Config{
		DefaultCipher:              packet.CipherAES256,
		DefaultHash:                crypto.SHA512,
		MinRSABits:                 2048,
		Time:                       func() time.Time { return now },
		MaxDecompressedMessageSize: &limit,
	}
}

func fingerprint(e *pgp.Entity) string { return fmt.Sprintf("%X", e.PrimaryKey.Fingerprint) }

func compositeSigner(a packet.PublicKeyAlgorithm) bool {
	return a == packet.PubKeyAlgoMldsa65Ed25519 || a == packet.PubKeyAlgoMldsa87Ed448
}

func encryptionAlgorithm(a packet.PublicKeyAlgorithm, strict bool) bool {
	switch a {
	case packet.PubKeyAlgoMlkem768X25519, packet.PubKeyAlgoMlkem1024X448:
		return true
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoECDH, packet.PubKeyAlgoX25519, packet.PubKeyAlgoX448:
		return !strict
	}
	return false
}

func allowedKey(k *packet.PublicKey, strict bool) bool {
	if k == nil {
		return false
	}
	if strict {
		return k.Version == 6 && (compositeSigner(k.PubKeyAlgo) || encryptionAlgorithm(k.PubKeyAlgo, true))
	}
	switch k.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		bits, err := k.BitLength()
		return err == nil && bits >= 2048
	case packet.PubKeyAlgoElGamal, packet.PubKeyAlgoDSA:
		return false
	}
	return true
}

func allowedEntity(e *pgp.Entity, strict bool) bool {
	return e != nil && allowedKey(e.PrimaryKey, strict) && (!strict || compositeSigner(e.PrimaryKey.PubKeyAlgo))
}

func signingKey(e *pgp.Entity, c *packet.Config, strict bool) error {
	if !allowedEntity(e, strict) {
		return errKey
	}
	k, ok := e.SigningKey(c.Now(), c)
	if !ok || k.PrivateKey == nil || k.PrivateKey.Encrypted || !allowedKey(k.PublicKey, strict) || (strict && !compositeSigner(k.PublicKey.PubKeyAlgo)) {
		return errKey
	}
	c.SigningKeyId = k.PublicKey.KeyId
	return nil
}

func Encrypt(recipients []*pgp.Entity, signer *pgp.Entity, plaintext []byte, strict bool) ([]byte, error) {
	if len(plaintext) > maxPlaintext {
		return nil, errSize
	}
	if len(recipients) == 0 || len(recipients) > maxRecipients {
		return nil, errKey
	}
	c := config()
	for _, e := range recipients {
		if !allowedEntity(e, strict) {
			return nil, errKey
		}
		k, ok := e.EncryptionKey(c.Now(), c)
		if !ok || !allowedKey(k.PublicKey, strict) || !encryptionAlgorithm(k.PublicKey.PubKeyAlgo, strict) {
			return nil, errKey
		}
	}
	var signers []*pgp.Entity
	if signer != nil {
		if err := signingKey(signer, c, strict); err != nil {
			return nil, err
		}
		signers = []*pgp.Entity{signer}
	}
	var b bytes.Buffer
	w, err := pgp.Encrypt(&b, recipients, nil, signers, nil, c)
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(plaintext); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	// Recipient preferences may change the negotiated cipher.
	if _, err = inspect(b.Bytes(), strict); err != nil {
		return nil, errMessage
	}
	return b.Bytes(), nil
}

// Check the packet tag before invoking the general-purpose parser.
func packetTag(header byte) byte {
	if header&0x80 == 0 {
		return 0
	}
	if header&0x40 == 0 {
		return (header >> 2) & 15
	}
	return header & 63
}

func validSignature(s *packet.Signature, strict bool) bool {
	if s == nil || (strict && (s.Version != 6 || !compositeSigner(s.PubKeyAlgo))) {
		return false
	}
	switch s.Hash {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_512:
		return true
	}
	return false
}

// Key IDs are lookup hints. Bind the checked signature to the actual key
// and, where present, its complete issuer fingerprint.
func signerMatches(s *packet.Signature, k *pgp.Key, strict bool) bool {
	if k == nil || !allowedKey(k.PublicKey, strict) || s == nil || s.IssuerKeyId == nil {
		return false
	}
	if *s.IssuerKeyId != k.PublicKey.KeyId || s.PubKeyAlgo != k.PublicKey.PubKeyAlgo {
		return false
	}
	if len(s.IssuerFingerprint) == 0 {
		return s.Version == 4
	}
	return bytes.Equal(s.IssuerFingerprint, k.PublicKey.Fingerprint)
}

func Decrypt(keys, trusted []*pgp.Entity, ciphertext []byte, strict, requireSignature bool) (*Result, error) {
	if _, err := inspect(ciphertext, strict); len(keys) == 0 || err != nil {
		return nil, errMessage
	}
	// ReadMessage uses a single ring. Strip all private fields on trust-only
	// entries and require that the signer came from the trusted part of the ring.
	var ring pgp.EntityList
	for _, e := range trusted {
		if !allowedEntity(e, strict) {
			return nil, errKey
		}
		pub := *e
		pub.PrivateKey = nil
		pub.Subkeys = slices.Clone(e.Subkeys)
		for i := range pub.Subkeys {
			pub.Subkeys[i].Primary = &pub
			pub.Subkeys[i].PrivateKey = nil
		}
		ring = append(ring, &pub)
	}
	for _, e := range keys {
		if !allowedEntity(e, strict) {
			return nil, errKey
		}
		// DecryptionKeys intentionally ignores revocation and expiration.
		// Keep historical non-revoked keys, but remove revoked private material.
		if e.Revoked(time.Time{}) {
			continue
		}
		key := *e
		key.Subkeys = slices.Clone(e.Subkeys)
		for i := range key.Subkeys {
			sub := &key.Subkeys[i]
			sub.Primary = &key
			if sub.Revoked(nil, time.Time{}) || !allowedKey(sub.PublicKey, strict) {
				sub.PrivateKey = nil
			}
		}
		ring = append(ring, &key)
	}
	md, err := pgp.ReadMessage(bytes.NewReader(ciphertext), ring, nil, config())
	if err != nil || !md.IsEncrypted || md.IsSymmetricallyEncrypted || !allowedKey(md.DecryptedWith.PublicKey, strict) {
		return nil, errMessage
	}
	switch md.DecryptedWithAlgorithm {
	case packet.CipherAES256:
	case packet.CipherAES128, packet.CipherAES192:
		if strict {
			return nil, errMessage
		}
	default:
		return nil, errMessage
	}
	// EOF triggers MDC/AEAD and signature checks. Never return partial data.
	body, err := io.ReadAll(io.LimitReader(md.UnverifiedBody, maxPlaintext+1))
	if err != nil || len(body) > maxPlaintext {
		return nil, errMessage
	}
	result := &Result{CipherBits: md.DecryptedWithAlgorithm.KeySize() * 8, Signed: md.IsSigned, Recipient: fingerprint(md.DecryptedWith.Entity)}
	for _, candidate := range md.SignatureCandidates {
		if !validSignature(candidate.CorrespondingSig, strict) {
			return nil, errSignature
		}
		if !requireSignature && errors.Is(candidate.SignatureError, pgperrors.ErrUnknownIssuer) {
			continue
		}
		if candidate.SignatureError != nil || !signerMatches(candidate.CorrespondingSig, candidate.SignedBy, strict) {
			return nil, errSignature
		}
		if !slices.Contains(ring[:len(trusted)], candidate.SignedByEntity) {
			if requireSignature {
				return nil, errSignature
			}
			continue
		}
		id := fingerprint(candidate.SignedByEntity)
		if !slices.Contains(result.VerifiedSigners, id) {
			result.VerifiedSigners = append(result.VerifiedSigners, id)
		}
		if !result.Verified {
			result.Verified = true
			result.Signer = fingerprint(candidate.SignedByEntity)
		}
	}
	if requireSignature && !result.Verified {
		return nil, errSignature
	}
	result.Plaintext = body
	return result, nil
}

func Sign(signer *pgp.Entity, input []byte, strict bool) ([]byte, error) {
	if len(input) > maxPlaintext {
		return nil, errSize
	}
	c := config()
	if err := signingKey(signer, c, strict); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := pgp.DetachSign(&b, []*pgp.Entity{signer}, bytes.NewReader(input), c); err != nil {
		return nil, err
	}
	if !detached(b.Bytes(), strict) {
		return nil, errSignature
	}
	return b.Bytes(), nil
}

func detached(data []byte, strict bool) bool {
	if len(data) == 0 || len(data) > maxMessage || packetTag(data[0]) != 2 {
		return false
	}
	r := bytes.NewReader(data)
	p, err := packet.Read(r)
	s, ok := p.(*packet.Signature)
	return err == nil && ok && r.Len() == 0 && validSignature(s, strict)
}

func Verify(trusted []*pgp.Entity, input, signature []byte, strict bool) (*Result, error) {
	if len(input) > maxPlaintext {
		return nil, errSize
	}
	if !detached(signature, strict) {
		return nil, errSignature
	}
	for _, e := range trusted {
		if !allowedEntity(e, strict) {
			return nil, errKey
		}
	}
	md, err := pgp.VerifyDetachedSignatureReader(pgp.EntityList(trusted), bytes.NewReader(input), bytes.NewReader(signature), config())
	if err != nil {
		return nil, errSignature
	}
	if _, err = io.Copy(io.Discard, md.UnverifiedBody); err != nil || md.SignatureError != nil || !signerMatches(md.Signature, md.SignedBy, strict) {
		return nil, errSignature
	}
	return &Result{Signed: true, Verified: true, Signer: fingerprint(md.SignedBy.Entity)}, nil
}
