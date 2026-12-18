package message

import (
	"bytes"
	"crypto"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

const (
	clearBegin = "-----BEGIN PGP SIGNED MESSAGE-----\n"
	clearSig   = "-----BEGIN PGP SIGNATURE-----\n"
	clearEnd   = "-----END PGP SIGNATURE-----"
)

var errClear = errors.New("cleartext requires unambiguous UTF-8 lines without trailing whitespace")

// The cleartext framework discards trailing spaces and tabs. Refuse them
// so the text returned after verification is exactly what was signed.
func clearLine(line string) bool {
	if strings.HasSuffix(line, " ") || strings.HasSuffix(line, "\t") {
		return false
	}
	for _, r := range line {
		if r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029') {
			return false
		}
	}
	return true
}

func hashHeader(sig *packet.Signature) string {
	if sig.Version == 6 {
		return ""
	}
	names := map[crypto.Hash]string{crypto.SHA256: "SHA256", crypto.SHA384: "SHA384", crypto.SHA512: "SHA512", crypto.SHA3_256: "SHA3-256", crypto.SHA3_512: "SHA3-512"}
	return "Hash: " + names[sig.Hash] + "\n"
}

func clearSignature(raw []byte, strict bool) (*packet.Signature, error) {
	if !detached(raw, strict) {
		return nil, errSignature
	}
	p, err := packet.Read(bytes.NewReader(raw))
	sig, ok := p.(*packet.Signature)
	if err != nil || !ok || sig.SigType != packet.SigTypeText {
		return nil, errSignature
	}
	return sig, nil
}

func signClear(e *pgp.Entity, input []byte, c *packet.Config, strict bool) ([]byte, error) {
	if !utf8.Valid(input) {
		return nil, errClear
	}
	text := strings.ReplaceAll(string(input), "\r\n", "\n")
	var escaped bytes.Buffer
	for line := range strings.SplitSeq(text, "\n") {
		if !clearLine(line) {
			return nil, errClear
		}
		if strings.HasPrefix(line, "-") {
			escaped.WriteString("- ")
		}
		escaped.WriteString(line)
		escaped.WriteByte('\n')
	}
	var raw bytes.Buffer
	if err := pgp.DetachSignWithParams(&raw, []*pgp.Entity{e}, strings.NewReader(text), &pgp.SignParams{TextSig: true, Config: c}); err != nil {
		return nil, err
	}
	sig, err := clearSignature(raw.Bytes(), strict)
	if err != nil {
		return nil, err
	}
	block, err := Encode(raw.Bytes(), true, sig.Version < 6)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString(clearBegin + hashHeader(sig) + "\n")
	out.Write(escaped.Bytes())
	out.WriteString(block)
	if out.Len() > maxMessage {
		return nil, errSize
	}
	return out.Bytes(), nil
}

func verifyClear(trusted []*pgp.Entity, signed []byte, strict bool) (*Result, error) {
	if !utf8.Valid(signed) {
		return nil, errClear
	}
	text := strings.ReplaceAll(string(signed), "\r\n", "\n")
	if strings.ContainsRune(text, '\r') {
		return nil, errClear
	}
	rest, ok := strings.CutPrefix(text, clearBegin)
	if !ok {
		return nil, errSignature
	}
	var header string
	if strings.HasPrefix(rest, "Hash: ") {
		line, tail, _ := strings.Cut(rest, "\n")
		header = line + "\n"
		rest = tail
	}
	rest, ok = strings.CutPrefix(rest, "\n")
	if !ok {
		return nil, errSignature
	}
	// The newline immediately before the signature is framing, not data.
	escaped, tail, ok := strings.Cut(rest, "\n"+clearSig)
	if !ok || !strings.HasPrefix(tail, "\n") || !strings.HasSuffix(strings.TrimSuffix(tail, "\n"), clearEnd) {
		return nil, errSignature
	}
	raw, err := Decode(clearSig+tail, true)
	if err != nil {
		return nil, errSignature
	}
	sig, err := clearSignature(raw, strict)
	if err != nil || header != hashHeader(sig) {
		return nil, errSignature
	}
	var plain bytes.Buffer
	for line := range strings.SplitSeq(escaped, "\n") {
		if strings.HasPrefix(line, "-") {
			if !strings.HasPrefix(line, "- -") && !strings.HasPrefix(line, "- From ") {
				return nil, errClear
			}
			line = line[2:]
		}
		if !clearLine(line) {
			return nil, errClear
		}
		plain.WriteString(line)
		plain.WriteByte('\n')
		if plain.Len() > maxPlaintext+1 {
			return nil, errSize
		}
	}
	body := plain.Bytes()[:plain.Len()-1]
	res, err := Verify(trusted, body, raw, strict)
	if err != nil {
		return nil, err
	}
	res.Plaintext = body
	return res, nil
}
