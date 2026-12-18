package message

import (
	"bytes"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

const (
	passphrasePasses         = 3
	passphraseLanes          = 4
	passphraseMemoryExponent = 16 // log2 of KiB
)

func passphraseConfig() *packet.Config {
	c := config()
	c.AEADConfig = &packet.AEADConfig{DefaultMode: packet.AEADModeGCM}
	c.S2KConfig = &s2k.Config{S2KMode: s2k.Argon2S2K, Argon2Config: &s2k.Argon2Config{
		NumberOfPasses: passphrasePasses, DegreeOfParallelism: passphraseLanes, Memory: 1 << passphraseMemoryExponent,
	}}
	return c
}

// EncryptPassphrase returns binary OpenPGP data with a single password
// recipient. It does not use or authenticate an OpenPGP identity.
func EncryptPassphrase(input, password []byte) ([]byte, error) {
	if len(input) > maxPlaintext || len(password) < 16 || len(password) > 4096 {
		return nil, errSize
	}
	var out bytes.Buffer
	w, err := pgp.SymmetricallyEncrypt(&out, password, nil, passphraseConfig())
	if err != nil {
		return nil, errMessage
	}
	if _, err = w.Write(input); err != nil {
		return nil, errMessage
	}
	if err = w.Close(); err != nil {
		return nil, errMessage
	}
	if _, _, err = passphrasePackets(out.Bytes()); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Check the complete outer packet sequence and S2K work factor before asking
// the provider to derive a key. The provider does not expose SKESK S2K fields
// or enforce the v6 count octets, so inspect these on the opaque packet.
func passphrasePackets(raw []byte) (*packet.SymmetricKeyEncrypted, *packet.SymmetricallyEncrypted, error) {
	if len(raw) == 0 || len(raw) > maxMessage {
		return nil, nil, errSize
	}
	// A v6 SKESK uses a current packet header and definite length.
	if len(raw) < 2 || raw[0] != 0xc3 || (raw[1] >= 224 && raw[1] < 255) {
		return nil, nil, errMessage
	}
	r := bytes.NewReader(raw)
	packets := packet.NewOpaqueReader(r)
	wrapped, err := packets.Next()
	if err != nil || wrapped.Tag != 3 {
		return nil, nil, errMessage
	}

	// RFC 9580 section 5.3.2: version, count, cipher, mode, S2K length,
	// Argon2 descriptor (type, salt, t, p, m), IV, encrypted key and tag.
	const descriptorLen = 1 + s2k.Argon2SaltSize + 3
	const params = 5 + 1 + s2k.Argon2SaltSize
	cipher, mode := packet.CipherAES256, packet.AEADModeGCM
	fields := 3 + descriptorLen + mode.IvLength()
	body := wrapped.Contents
	if len(body) != 2+fields+cipher.KeySize()+mode.TagLength() ||
		body[0] != 6 || int(body[1]) != fields || body[2] != byte(cipher) || body[3] != byte(mode) ||
		int(body[4]) != descriptorLen || body[5] != byte(s2k.Argon2S2K) ||
		body[params] != passphrasePasses || body[params+1] != passphraseLanes || body[params+2] != passphraseMemoryExponent {
		return nil, nil, errMessage
	}

	encrypted, err := packets.Next()
	if err != nil || encrypted.Tag != 18 || r.Len() != 0 {
		return nil, nil, errMessage
	}
	p, err := encrypted.Parse()
	data, ok := p.(*packet.SymmetricallyEncrypted)
	if err != nil || !ok || !data.IntegrityProtected || data.Version != 2 || data.Cipher != cipher || data.Mode != mode || data.ChunkSizeByte > 16 {
		return nil, nil, errMessage
	}
	// Each chunk has an authentication tag. A final tag covers the stream.
	tag := mode.TagLength()
	chunks := len(encrypted.Contents) - 4 - len(data.Salt) - tag
	chunkSize := 1 << (6 + data.ChunkSizeByte)
	if tail := chunks % (chunkSize + tag); chunks < tag+8 || tail > 0 && tail <= tag {
		return nil, nil, errMessage
	}

	p, err = wrapped.Parse()
	session, ok := p.(*packet.SymmetricKeyEncrypted)
	if err != nil || !ok || session.Version != 6 || session.CipherFunc != cipher || session.Mode != mode {
		return nil, nil, errMessage
	}
	return session, data, nil
}

// DecryptPassphrase makes one password attempt. Only one authenticated,
// unsigned and uncompressed literal packet can release plaintext.
func DecryptPassphrase(ciphertext, password []byte) ([]byte, error) {
	if len(password) < 16 || len(password) > 4096 {
		return nil, errSize
	}
	session, data, err := passphrasePackets(ciphertext)
	if err != nil {
		return nil, err
	}
	key, _, err := session.Decrypt(password)
	defer clear(key)
	if err != nil || len(key) != data.Cipher.KeySize() {
		return nil, errMessage
	}
	stream, err := data.Decrypt(data.Cipher, key)
	if err != nil {
		return nil, errMessage
	}
	// Close verifies the final tag. Never interpret unauthenticated contents.
	inner, readErr := io.ReadAll(io.LimitReader(stream, maxMessage+1))
	defer clear(inner)
	closeErr := stream.Close()
	if readErr != nil || closeErr != nil || len(inner) == 0 || len(inner) > maxMessage || packetTag(inner[0]) != 11 {
		return nil, errMessage
	}
	r := bytes.NewReader(inner)
	p, err := packet.Read(r)
	literal, ok := p.(*packet.LiteralData)
	if err != nil || !ok {
		return nil, errMessage
	}
	plain, err := io.ReadAll(io.LimitReader(literal.Body, maxPlaintext+1))
	if err != nil || r.Len() != 0 || len(plain) > maxPlaintext {
		clear(plain)
		return nil, errMessage
	}
	return plain, nil
}
