// Disposable compatibility peer for GopenPGP's high-level API.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"github.com/ProtonMail/gopenpgp/v3/constants"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/ProtonMail/gopenpgp/v3/profile"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func write(path string, data []byte) {
	if err := os.WriteFile(path, data, 0600); err != nil {
		panic(err)
	}
}

func main() {
	level := constants.StandardSecurity
	suite := profile.Default()
	switch os.Args[1] {
	case "gnupg":
	case "legacy-rsa":
		suite = profile.RFC4880()
	case "pqc-hybrid":
		suite = profile.PQC()
	case "pqc-high":
		suite = profile.PQC()
		level = constants.HighSecurity
	default:
		panic("unknown profile")
	}
	text := []byte("OpenPGP exchange\n")
	h := crypto.PGPWithProfile(suite)
	peer := must(crypto.NewKey(must(os.ReadFile("go.pub"))))
	verifier := must(h.Verify().VerificationKey(peer).New())
	result := must(verifier.VerifyDetached(text, must(os.ReadFile("go.sig")), crypto.Bytes))
	if err := result.SignatureError(); err != nil {
		panic(err)
	}
	key := must(h.KeyGeneration().AddUserId("Peer", "peer@example.test").New().GenerateKeyWithSecurity(level))
	write("peer.pub", must(key.GetPublicKey()))
	signer := must(h.Sign().SigningKey(key).Detached().New())
	write("peer.sig", must(signer.Sign(text, crypto.Bytes)))
	sender := must(h.Encryption().Recipient(peer).New())
	write("peer.pgp", must(sender.Encrypt(text)).Bytes())
	fmt.Println("ready")
	must(io.Copy(io.Discard, os.Stdin))
	receiver := must(h.Decryption().DecryptionKey(key).New())
	clear := must(receiver.Decrypt(must(os.ReadFile("go.pgp")), crypto.Bytes))
	if !bytes.Equal(clear.Bytes(), text) {
		panic("wrong plaintext")
	}
}
