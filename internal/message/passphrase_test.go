package message

import (
	"bytes"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

var testPassword = []byte("disposable passphrase test")

func TestPassphrase(t *testing.T) {
	for _, input := range [][]byte{nil, {0, 255, 13, 10}, bytes.Repeat([]byte("message!"), maxPlaintext/8)} {
		encrypted, err := EncryptPassphrase(input, testPassword)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := DecryptPassphrase(encrypted, testPassword)
		if err != nil || !bytes.Equal(plain, input) {
			t.Fatal("round trip", len(input), err)
		}
	}
	if _, err := EncryptPassphrase(make([]byte, maxPlaintext+1), testPassword); err == nil {
		t.Fatal("accepted oversized input")
	}
	for _, password := range [][]byte{nil, []byte("short"), make([]byte, 4097)} {
		if _, err := EncryptPassphrase(nil, password); err == nil {
			t.Fatal("accepted password outside bounds")
		}
	}
}

func TestPassphraseProvider(t *testing.T) {
	input := []byte("test data")
	encrypted, err := EncryptPassphrase(input, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	prompt := func(keys []pgp.Key, symmetric bool) ([]byte, error) {
		calls++
		if calls != 1 || !symmetric || len(keys) != 0 {
			return nil, errMessage
		}
		return testPassword, nil
	}
	md, err := pgp.ReadMessage(bytes.NewReader(encrypted), pgp.EntityList{}, prompt, nil)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := io.ReadAll(md.UnverifiedBody)
	if err != nil || !md.IsEncrypted || md.IsSigned || calls != 1 || !bytes.Equal(recovered, input) {
		t.Fatal("provider round trip", err)
	}
	if p, err := DecryptPassphrase(encrypted, []byte("different password")); err == nil || p != nil {
		t.Fatal("wrong password accepted")
	}
	encrypted[len(encrypted)-1] ^= 1
	if p, err := DecryptPassphrase(encrypted, testPassword); err == nil || p != nil {
		t.Fatal("failed final tag released plaintext")
	}
}

func TestPassphrasePreflight(t *testing.T) {
	encrypted, err := EncryptPassphrase([]byte("test data"), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	packets := packet.NewOpaqueReader(bytes.NewReader(encrypted))
	session, err := packets.Next()
	if err != nil {
		t.Fatal(err)
	}
	body, err := packets.Next()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(session.Contents[22:25], []byte{3, 4, 16}) {
		t.Fatal("wrong Argon2 parameters")
	}
	reject := func(ps ...*packet.OpaquePacket) {
		t.Helper()
		var b bytes.Buffer
		for _, p := range ps {
			if err := p.Serialize(&b); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := passphrasePackets(b.Bytes()); err == nil {
			t.Fatal("invalid packet accepted")
		}
	}
	reject(session, session, body)
	reject(session, body, body)
	reject(body)
	reject(session)
	for _, i := range []int{0, 1, 2, 3, 4, 5, 22, 23, 24} {
		session.Contents[i] ^= 1
		reject(session, body)
		session.Contents[i] ^= 1
	}
	for _, i := range []int{0, 1, 2, 3} {
		body.Contents[i] ^= 128
		reject(session, body)
		body.Contents[i] ^= 128
	}
	e := entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	public, err := Encrypt([]*pgp.Entity{e}, nil, []byte("public"), true)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := packet.NewOpaqueReader(bytes.NewReader(public)).Next()
	if err != nil {
		t.Fatal(err)
	}
	reject(recipient, session, body)
	reject(session, recipient, body)
}

func TestPassphraseNoSignedOrCompressed(t *testing.T) {
	signer := entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	compression := passphraseConfig()
	compression.DefaultCompressionAlgo = packet.CompressionZLIB
	for _, params := range []*pgp.EncryptParams{
		{Config: passphraseConfig(), Signers: []*pgp.Entity{signer}},
		{Config: compression},
	} {
		var b bytes.Buffer
		w, err := pgp.SymmetricallyEncryptWithParams(testPassword, &b, params)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte("input")); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		if p, err := DecryptPassphrase(b.Bytes(), testPassword); err == nil || p != nil {
			t.Fatal("accepted unexpected packet sequence")
		}
	}
}

type passphraseLiteralSink struct{ io.Writer }

func (passphraseLiteralSink) Close() error { return nil }

func TestPassphraseMultipleLiterals(t *testing.T) {
	c := passphraseConfig()
	var ciphertext bytes.Buffer
	key, err := packet.SerializeSymmetricKeyEncrypted(&ciphertext, testPassword, c)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	suite := packet.CipherSuite{Cipher: c.Cipher(), Mode: c.AEAD().Mode()}
	stream, err := packet.SerializeSymmetricallyEncrypted(&ciphertext, c.Cipher(), true, suite, key, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"first", "second"} {
		literal, err := packet.SerializeLiteral(passphraseLiteralSink{stream}, true, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(literal, text); err != nil {
			t.Fatal(err)
		}
		if err = literal.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err = stream.Close(); err != nil {
		t.Fatal(err)
	}
	if p, err := DecryptPassphrase(ciphertext.Bytes(), testPassword); err == nil || p != nil {
		t.Fatal("multiple literal packets accepted")
	}
}
