package cert

import (
	"crypto"
	"errors"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

const (
	protectionBudget = (16 * 3 * 64) << 20
	exportS2KCount   = 65011712
	exportPasses     = 3
	exportMemoryKiB  = 64 << 10
)

// FitsExportBudget prevents growth beyond the protected importer’s aggregate
// work limit. Revocation and primary replacement must remain possible.
func FitsExportBudget(e *pgp.Entity) bool {
	cost := exportS2KCount
	if e.PrimaryKey.Version == 6 {
		cost = exportPasses * exportMemoryKiB * 1024
	}
	return len(e.Subkeys)+1 <= protectionBudget/cost
}

// ExportProtected wraps a complete secret key in passphrase protection.
// Encrypt a separate copy so stored material and the caller stay unlocked.
func ExportProtected(e *pgp.Entity, passphrase []byte) (string, error) {
	if len(passphrase) == 0 || len(passphrase) > 4096 {
		return "", errors.New("a nonempty passphrase of at most 4096 bytes is required")
	}
	c, err := mutation(e)
	if err != nil {
		return "", err
	}
	for _, sub := range e.Subkeys {
		k := sub.PrivateKey
		if k == nil || k.Dummy() || k.Encrypted || k.PrivateKey == nil {
			return "", errors.New("all private subkeys must be present and unlocked")
		}
	}
	if c.V6Keys {
		c.S2KConfig = &s2k.Config{S2KMode: s2k.Argon2S2K, Argon2Config: &s2k.Argon2Config{Memory: exportMemoryKiB, NumberOfPasses: exportPasses, DegreeOfParallelism: 4}}
	} else {
		c.S2KConfig = &s2k.Config{S2KMode: s2k.IteratedSaltedS2K, Hash: crypto.SHA256, S2KCount: exportS2KCount}
	}
	raw, err := Serialize(e, true)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	clone, err := Load(raw)
	if err != nil {
		return "", err
	}
	if err = clone.EncryptPrivateKeys(passphrase, c); err != nil {
		return "", err
	}
	if !clone.PrivateKey.Encrypted {
		return "", errInvalid
	}
	for _, sub := range clone.Subkeys {
		if !sub.PrivateKey.Encrypted {
			return "", errInvalid
		}
	}
	wrapped, err := Serialize(clone, true)
	if err != nil {
		return "", err
	}
	if _, err = inventory(wrapped, true); err != nil {
		return "", err
	}
	var b strings.Builder
	w, err := armor.EncodeWithChecksumOption(&b, pgp.PrivateKeyType, nil, !c.V6Keys)
	if err != nil {
		return "", err
	}
	if _, err = w.Write(wrapped); err != nil {
		return "", err
	}
	if err = w.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}
