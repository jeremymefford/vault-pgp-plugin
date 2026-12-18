package cert

import (
	"bytes"
	"errors"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

var errRevocation = errors.New("expected a valid permanent primary key revocation for this certificate")

// Revocation exports a single key revocation packet without changing the entity.
func Revocation(e *pgp.Entity, reason string) (string, error) {
	c, err := mutation(e)
	if err != nil {
		return "", err
	}
	copyEntity := *e
	copyEntity.Revocations = nil
	if err = copyEntity.Revoke(packet.NoReason, reason, c); err != nil {
		return "", err
	}
	return publicArmor(e.PrimaryKey.Version, copyEntity.Revocations[0].Packet.Serialize)
}

// ApplyRevocation accepts one binary or armored primary key revocation. A
// successful application works for both private and public certificates.
func ApplyRevocation(e *pgp.Entity, raw []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = errRevocation
		}
	}()
	if len(raw) == 0 || len(raw) > 128<<10 {
		return errRevocation
	}
	if raw[0]&128 == 0 {
		kind := pgp.PublicKeyType
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN PGP SIGNATURE-----")) {
			kind = "PGP SIGNATURE"
		}
		raw, err = decodeArmor(raw, kind)
		if err != nil {
			return errRevocation
		}
	}
	r := bytes.NewReader(raw)
	op, err := packet.NewOpaqueReader(r).Next()
	if err != nil || op.Tag != 2 || r.Len() != 0 {
		return errRevocation
	}
	p, err := op.Parse()
	if err != nil {
		return errRevocation
	}
	sig, ok := p.(*packet.Signature)
	key := e.PrimaryKey
	if !ok || sig.SigType != packet.SigTypeKeyRevocation || !validMetadata(sig, key, time.Now()) || key.VerifyRevocationSignature(sig) != nil {
		return errRevocation
	}
	var encoded bytes.Buffer
	if err = sig.Serialize(&encoded); err != nil {
		return errRevocation
	}
	canonical, err := packet.NewOpaqueReader(&encoded).Next()
	if err != nil || !bytes.Equal(op.Contents, canonical.Contents) {
		return errRevocation
	}
	if e.Revoked(time.Now()) {
		return errors.New("primary key already revoked")
	}
	e.Revocations = append(e.Revocations, packet.NewVerifiableSig(sig))
	return nil
}

// Reject future and temporary signatures so a staged update cannot become
// effective or roll back later without another explicit update.
func validMetadata(sig *packet.Signature, key *packet.PublicKey, now time.Time) bool {
	var config packet.Config
	if sig.Version != key.Version || sig.PubKeyAlgo != key.PubKeyAlgo || !sig.CheckKeyIdOrFingerprint(key) ||
		sig.CreationTime.Before(key.CreationTime) || sig.CreationTime.After(now) ||
		sig.SigLifetimeSecs != nil && *sig.SigLifetimeSecs != 0 || config.RejectHashAlgorithm(sig.Hash) {
		return false
	}
	for _, n := range sig.Notations {
		if n.IsCritical && !config.KnownNotation(n.Name) {
			return false
		}
	}
	return true
}
