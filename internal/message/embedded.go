package message

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// SignEmbedded returns a binary signed message, or a complete printable
// cleartext signature. Binary messages can be armored with Encode.
func SignEmbedded(signer *pgp.Entity, input []byte, strict, cleartext bool) ([]byte, error) {
	if len(input) > maxPlaintext {
		return nil, errSize
	}
	c := config()
	if err := signingKey(signer, c, strict); err != nil {
		return nil, err
	}
	if cleartext {
		return signClear(signer, input, c, strict)
	}
	var out bytes.Buffer
	w, err := pgp.Sign(&out, []*pgp.Entity{signer}, nil, c)
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(input); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	if out.Len() > maxMessage {
		return nil, errSize
	}
	return out.Bytes(), nil
}

// VerifyEmbedded releases only the signed literal bytes. OpenPGP file
// metadata is not authenticated and is intentionally omitted.
func VerifyEmbedded(trusted []*pgp.Entity, signed []byte, strict, cleartext bool) (*Result, error) {
	if len(signed) == 0 || len(signed) > maxMessage {
		return nil, errSize
	}
	if cleartext {
		return verifyClear(trusted, signed, strict)
	}
	for _, e := range trusted {
		if !allowedEntity(e, strict) {
			return nil, errKey
		}
	}
	if packetTag(signed[0]) == 8 {
		var err error
		signed, err = uncompressSigned(signed)
		if err != nil {
			return nil, err
		}
	}
	if !singleSignedMessage(signed) {
		return nil, errSignature
	}
	md, err := pgp.ReadMessage(bytes.NewReader(signed), pgp.EntityList(trusted), nil, config())
	if err != nil || md.IsEncrypted || !md.IsSigned || len(md.SignatureCandidates) != 1 {
		return nil, errSignature
	}
	plain, err := io.ReadAll(io.LimitReader(md.UnverifiedBody, maxPlaintext+1))
	if err != nil || len(plain) > maxPlaintext || md.SignatureError != nil || !validSignature(md.Signature, strict) || !signerMatches(md.Signature, md.SignedBy, strict) {
		return nil, errSignature
	}
	return &Result{Plaintext: plain, Signed: true, Verified: true, Signer: fingerprint(md.SignedBy.Entity)}, nil
}

// Require exactly one one-pass signature, literal packet, and signature.
// This also excludes encryption before passing the keyring to ReadMessage.
func singleSignedMessage(raw []byte) bool {
	r := bytes.NewReader(raw)
	for _, tag := range []byte{4, 11, 2} {
		if r.Len() == 0 || packetTag(raw[len(raw)-r.Len()]) != tag {
			return false
		}
		p, err := packet.Read(r)
		if err != nil {
			return false
		}
		switch v := p.(type) {
		case *packet.OnePassSignature:
			if !v.IsLast || v.SigType != packet.SigTypeBinary {
				return false
			}
		case *packet.LiteralData:
			n, err := io.Copy(io.Discard, io.LimitReader(v.Body, maxPlaintext+1))
			if err != nil || n > maxPlaintext {
				return false
			}
		case *packet.Signature:
			if v.SigType != packet.SigTypeBinary {
				return false
			}
		default:
			return false
		}
	}
	return r.Len() == 0
}

// GnuPG normally wraps signed messages in a ZIP or ZLIB packet. Consume
// exactly one stream and reject trailing data, even inside the packet.
func uncompressSigned(raw []byte) ([]byte, error) {
	r := bytes.NewReader(raw)
	op, err := packet.NewOpaqueReader(r).Next()
	if err != nil || r.Len() != 0 || len(op.Contents) < 2 {
		return nil, errSignature
	}
	compressed := bytes.NewReader(op.Contents[1:])
	var stream io.ReadCloser
	switch packet.CompressionAlgo(op.Contents[0]) {
	case packet.CompressionZIP:
		stream = flate.NewReader(compressed)
	case packet.CompressionZLIB:
		stream, err = zlib.NewReader(compressed)
		if err != nil {
			return nil, errSignature
		}
	default:
		return nil, errSignature
	}
	defer stream.Close()
	body, err := io.ReadAll(io.LimitReader(stream, maxMessage+1))
	if err != nil || len(body) > maxMessage || compressed.Len() != 0 {
		return nil, errSignature
	}
	return body, nil
}
