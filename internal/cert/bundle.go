package cert

import (
	"bytes"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// BundleEntry retains original validated packet order and encoding for exact
// replay checks. Serializing the entity again can reorder its user IDs.
type BundleEntry struct {
	Entity *pgp.Entity
	Binary []byte
}

// ParseBundle accepts a single public armor block or a binary stream of
// transferable public keys. Never skip a malformed or unsupported certificate.
func ParseBundle(raw []byte, armored bool) ([]BundleEntry, error) {
	if len(raw) == 0 || len(raw) > 12<<20 {
		return nil, errInvalid
	}
	if armored {
		var err error
		raw, err = decodeArmor(raw, pgp.PublicKeyType)
		if err != nil {
			return nil, errInvalid
		}
	}
	if len(raw) > 8<<20 {
		return nil, errInvalid
	}
	r := bytes.NewReader(raw)
	reader := packet.NewOpaqueReader(r)
	var starts []int
	packetCount := 0
	for r.Len() > 0 {
		offset := len(raw) - r.Len()
		op, err := reader.Next()
		if err != nil {
			return nil, errInvalid
		}
		switch op.Tag {
		case 6: // public primary
			if len(starts) >= 50 {
				return nil, errInvalid
			}
			starts = append(starts, offset)
			packetCount = 0
		case 2, 13, 14: // signatures, user IDs and public subkeys
			if len(starts) == 0 {
				return nil, errInvalid
			}
		default:
			return nil, errInvalid
		}
		// Enforce the inventory limit during splitting as well as parsing.
		packetCount++
		if packetCount > 128 {
			return nil, errInvalid
		}
	}
	if len(starts) == 0 {
		return nil, errInvalid
	}
	starts = append(starts, len(raw))
	seen := make(map[string]bool)
	out := make([]BundleEntry, 0, len(starts)-1)
	for i, start := range starts[:len(starts)-1] {
		end := starts[i+1]
		binary := raw[start:end:end]
		e, err := Parse(binary, false, nil)
		if err != nil {
			return nil, err
		}
		fp := string(e.PrimaryKey.Fingerprint)
		if seen[fp] {
			return nil, errInvalid
		}
		seen[fp] = true
		out = append(out, BundleEntry{Entity: e, Binary: binary})
	}
	return out, nil
}
