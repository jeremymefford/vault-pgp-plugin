package message

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func TestEmbedded(t *testing.T) {
	for _, algo := range []packet.PublicKeyAlgorithm{packet.PubKeyAlgoMldsa65Ed25519, packet.PubKeyAlgoMldsa87Ed448, packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoRSA} {
		e := entity(t, algo)
		trusted := []*pgp.Entity{e}
		strict := compositeSigner(algo)
		for _, clear := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/clear=%t", algo, clear), func(t *testing.T) {
				plain := []byte("hello\n- line\nFrom sender\nこんにちは\n")
				if !clear {
					plain = append(plain, 0, 255)
				}
				signed, err := SignEmbedded(e, plain, strict, clear)
				if err != nil {
					t.Fatal(err)
				}
				if !clear {
					armor, err := Encode(signed, false, !strict)
					if err != nil {
						t.Fatal(err)
					}
					signed, err = Decode(armor, false)
					if err != nil {
						t.Fatal(err)
					}
				}
				res, err := VerifyEmbedded(trusted, signed, strict, clear)
				if err != nil || !bytes.Equal(res.Plaintext, plain) || !res.Signed || !res.Verified || res.Signer != fingerprint(e) {
					t.Fatalf("roundtrip %+v %v", res, err)
				}
				reject := func(raw []byte, keys []*pgp.Entity, required bool) {
					t.Helper()
					if result, err := VerifyEmbedded(keys, raw, required, clear); err == nil || result != nil {
						t.Fatal("unverified result")
					}
				}
				reject(signed, nil, strict)
				reject(append([]byte("unsigned"), signed...), trusted, strict)
				reject(append(signed, []byte("unsigned")...), trusted, strict)
				reject(bytes.Replace(signed, []byte("hello"), []byte("other"), 1), trusted, strict)
				reject(signed[:len(signed)-5], trusted, strict)
				if !strict {
					reject(signed, trusted, true)
				}
			})
		}
	}
}

func TestClearCanonicalization(t *testing.T) {
	e := entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	trusted := []*pgp.Entity{e}
	for _, text := range []string{"", "\n", "abc", "abc\n", "-", "\n\n-\n", "-----BEGIN PGP SIGNATURE-----\n"} {
		signed, err := SignEmbedded(e, bytes.ReplaceAll([]byte(text), []byte("\n"), []byte("\r\n")), true, true)
		if err != nil {
			t.Fatal(err)
		}
		crlf := bytes.ReplaceAll(signed, []byte("\n"), []byte("\r\n"))
		res, err := VerifyEmbedded(trusted, crlf, true, true)
		if err != nil || string(res.Plaintext) != text {
			t.Fatalf("%q %+v %v", text, res, err)
		}
	}
	for _, bad := range []string{"trailing ", "tabs\t\n", "\r", "\xff", "a\x00b", "hi\u202e", "line\u2028break"} {
		if _, err := SignEmbedded(e, []byte(bad), true, true); err == nil {
			t.Fatalf("signed %q", bad)
		}
	}
	signed, err := SignEmbedded(e, []byte("hello\n-test"), true, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"hello", "hello "}, {"hello", "- hello"}, {"- -test", "-test"}, {"MESSAGE-----\n", "MESSAGE-----\nHash: SHA256\n"}, {"SIGNATURE-----\n\n", "SIGNATURE-----\nComment: unknown\n\n"}} {
		modified := bytes.Replace(signed, []byte(change[0]), []byte(change[1]), 1)
		if res, err := VerifyEmbedded(trusted, modified, true, true); err == nil || res != nil {
			t.Fatal(change)
		}
	}
}

func TestEmbeddedGnuPG(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("GnuPG unavailable")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	e := entity(t, packet.PubKeyAlgoEdDSA)
	var pub bytes.Buffer
	if err := e.Serialize(&pub); err != nil {
		t.Fatal(err)
	}
	gpg := func(input []byte, options ...string) {
		t.Helper()
		args := []string{"--no-options", "--homedir", dir, "--batch", "--no-autostart"}
		cmd := exec.Command("gpg", append(args, options...)...)
		cmd.Stdin = bytes.NewReader(input)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	gpg(pub.Bytes(), "--import")
	for _, clear := range []bool{false, true} {
		signed, err := SignEmbedded(e, []byte("hello\n-test\n"), false, clear)
		if err != nil {
			t.Fatal(err)
		}
		gpg(signed, "--verify")
	}
}

// Only the disposable certificate generated for this test enters GNUPGHOME.
func TestEmbeddedFromGnuPG(t *testing.T) {
	if os.Getenv("VPGP_GPG_TEST") != "1" {
		t.Skip("set VPGP_GPG_TEST=1 to start a disposable GnuPG agent")
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("GnuPG unavailable")
	}
	if _, err := exec.LookPath("gpgconf"); err != nil {
		t.Skip("gpgconf unavailable")
	}
	// Leave space for the agent's Unix socket name under macOS TMPDIR.
	dir, err := os.MkdirTemp("", "pgp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--homedir", dir, "--kill", "gpg-agent")
		cmd.Env = append(os.Environ(), "GNUPGHOME="+dir)
		if err := cmd.Run(); err != nil {
			t.Log(err)
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	e := entity(t, packet.PubKeyAlgoEdDSA)
	var secret bytes.Buffer
	if err := e.SerializePrivateWithoutSigning(&secret, nil); err != nil {
		t.Fatal(err)
	}
	gpg := func(input []byte, action string) []byte {
		t.Helper()
		var stderr bytes.Buffer
		cmd := exec.Command("gpg", "--no-options", "--homedir", dir, "--batch", "--pinentry-mode", "loopback", action)
		cmd.Env = append(os.Environ(), "GNUPGHOME="+dir)
		cmd.Stdin = bytes.NewReader(input)
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v %s", action, err, stderr.String())
		}
		return out
	}
	gpg(secret.Bytes(), "--import")
	input := []byte("hello\n- test\nFrom sender")
	for _, action := range []string{"--sign", "--clearsign"} {
		signed := gpg(input, action)
		res, err := VerifyEmbedded([]*pgp.Entity{e}, signed, false, action == "--clearsign")
		if err != nil || !bytes.Equal(res.Plaintext, input) {
			t.Fatalf("%s %+v %v", action, res, err)
		}
	}
}

func TestEmbeddedLimits(t *testing.T) {
	e := entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	trusted := []*pgp.Entity{e}
	long := bytes.Repeat([]byte("a"), maxPlaintext+1)
	oversized := make([]byte, maxMessage+1)
	for _, clear := range []bool{false, true} {
		if _, err := SignEmbedded(e, long, true, clear); err == nil {
			t.Fatal("oversize signature input")
		}
		if res, err := VerifyEmbedded(trusted, oversized, true, clear); err == nil || res != nil {
			t.Fatal("oversize message")
		}
		signed, err := SignEmbedded(e, long[:maxPlaintext], true, clear)
		if err != nil {
			t.Fatal(err)
		}
		if res, err := VerifyEmbedded(trusted, signed, true, clear); err != nil || len(res.Plaintext) != maxPlaintext {
			t.Fatal("at limit", err)
		}
	}
}
