package message

import (
	"encoding/base64"
	"errors"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

var errArmor = errors.New("invalid OpenPGP armor")

func armorType(signature bool) string {
	if signature {
		return pgp.SignatureType
	}
	return pgp.MessageType
}

// Encode adds the CRC expected by older GnuPG versions for classical keys.
// RFC 9580 omits the CRC for v6 signatures and SEIPDv2 messages.
func Encode(raw []byte, signature, legacyCRC bool) (string, error) {
	if len(raw) == 0 || len(raw) > maxMessage {
		return "", errSize
	}
	var output strings.Builder
	w, err := armor.EncodeWithChecksumOption(&output, armorType(signature), nil, legacyCRC)
	if err != nil {
		return "", err
	}
	if _, err = w.Write(raw); err != nil {
		return "", err
	}
	if err = w.Close(); err != nil {
		return "", err
	}
	return output.String(), nil
}

// Decode requires one complete block. The streaming armor reader otherwise
// ignores leading garbage and may stop at a checksum without seeing a footer.
func Decode(armored string, signature bool) ([]byte, error) {
	if len(armored) > 2*maxMessage {
		return nil, errSize
	}
	kind := armorType(signature)
	text := strings.ReplaceAll(strings.TrimSpace(armored), "\r\n", "\n")
	text, ok := strings.CutPrefix(text, "-----BEGIN "+kind+"-----\n")
	if !ok {
		return nil, errArmor
	}
	text, ok = strings.CutSuffix(text, "\n-----END "+kind+"-----")
	if !ok {
		return nil, errArmor
	}
	for {
		line, rest, found := strings.Cut(text, "\n")
		if !found {
			return nil, errArmor
		}
		text = rest
		if line == "" {
			break
		}
		if !strings.Contains(line, ": ") || strings.HasPrefix(line, "-----") {
			return nil, errArmor
		}
	}
	// A legacy CRC24 is optional and is not an authentication mechanism.
	if body, crc, found := strings.Cut(text, "\n="); found {
		if len(crc) != 4 {
			return nil, errArmor
		}
		if b, err := base64.StdEncoding.DecodeString(crc); err != nil || len(b) != 3 {
			return nil, errArmor
		}
		text = body
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) == 0 || len(raw) > maxMessage {
		return nil, errArmor
	}
	return raw, nil
}
