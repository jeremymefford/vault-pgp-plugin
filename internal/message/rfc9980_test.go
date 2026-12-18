package message_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
	"github.com/jeremymefford/vault-pgp-plugin/internal/message"
)

// Public fixtures from https://www.rfc-editor.org/rfc/rfc9980.txt,
// Appendix A.3.2 and A.3.4, with the text edition's indentation removed.
func TestRFC9980Detached(t *testing.T) {
	public, err := os.ReadFile("testdata/rfc9980-a3-public.asc")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cert.Parse(public, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	armored, err := os.ReadFile("testdata/rfc9980-a3-signature.asc")
	if err != nil {
		t.Fatal(err)
	}
	block, err := armor.Decode(bytes.NewReader(armored))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := io.ReadAll(block.Body)
	if err != nil {
		t.Fatal(err)
	}
	ring := []*pgp.Entity{signer}
	result, err := message.Verify(ring, []byte("Testing\n"), sig, true)
	if err != nil || !result.Verified {
		t.Fatalf("RFC signature verification failed: %v", err)
	}
	if _, err := message.Verify(ring, []byte("Changed\n"), sig, true); err == nil {
		t.Fatal("accepted a changed message")
	}
}

// TestRFC9980Encrypted uses the public test-only example keys in the official
// RFC text. No private fixtures are installed or included in the binary.
func TestRFC9980Encrypted(t *testing.T) {
	file := os.Getenv("RFC9980_TEXT")
	if file == "" {
		t.Skip("set RFC9980_TEXT to the RFC Editor text edition")
	}
	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(text)) != "3d2b30bdaecaf28bfde85545bd24e661a97f1e7b371a963778d4314a678c93ac" {
		t.Fatal("unexpected RFC text digest")
	}
	example := func(section, kind string) []byte {
		t.Helper()
		_, body, ok := strings.Cut(string(text), "\n"+section+".  ")
		if !ok {
			t.Fatal(section)
		}
		begin, end := "-----BEGIN PGP "+kind+"-----", "-----END PGP "+kind+"-----"
		_, body, ok = strings.Cut(body, begin)
		if !ok {
			t.Fatal(begin)
		}
		body, _, ok = strings.Cut(body, end)
		if !ok {
			t.Fatal(end)
		}
		return []byte(begin + strings.ReplaceAll(body, "\n   ", "\n") + end)
	}
	for _, section := range []string{"A.3", "A.4"} {
		t.Run(section, func(t *testing.T) {
			key, err := cert.Parse(example(section+".1", "PRIVATE KEY BLOCK"), true, nil)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := cert.Parse(example(section+".2", "PUBLIC KEY BLOCK"), false, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := message.Decode(string(example(section+".3", "MESSAGE")), false)
			if err != nil {
				t.Fatal(err)
			}
			result, err := message.Decrypt([]*pgp.Entity{key}, []*pgp.Entity{pub}, raw, true, true)
			if err != nil || !result.Verified || string(result.Plaintext) != "Testing\n" {
				t.Fatalf("official decryption and verification failed: %v", err)
			}
		})
	}
}
