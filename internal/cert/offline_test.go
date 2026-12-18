package cert

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func TestGnuPGOffline(t *testing.T) {
	if os.Getenv("VAULT_PGP_TEST_GPG") != "1" {
		t.Skip("set VAULT_PGP_TEST_GPG=1 to exercise a disposable GnuPG home")
	}
	home, err := os.MkdirTemp("", "pgp-")
	check(t, err)
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent")
		cmd.Env = append(os.Environ(), "GNUPGHOME="+home)
		if err := cmd.Run(); err != nil {
			t.Log(err)
		}
		if err := os.RemoveAll(home); err != nil {
			t.Error(err)
		}
	})
	pass := []byte("disposable export test passphrase")
	e := generate(t, "gnupg")
	wrapped, err := ExportProtected(e, pass)
	check(t, err)
	gpg := func(args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "gpg", append([]string{"--no-options", "--homedir", home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase-fd", "0"}, args...)...)
		cmd.Env = append(os.Environ(), "GNUPGHOME="+home)
		cmd.Stdin = bytes.NewReader(append(pass, '\n'))
		out, err := cmd.Output()
		if err != nil {
			if e, ok := err.(*exec.ExitError); ok {
				t.Fatalf("gpg: %s", e.Stderr)
			}
			t.Fatal(err)
		}
		return out
	}
	path := filepath.Join(home, "wrapped.asc")
	check(t, os.WriteFile(path, []byte(wrapped), 0600))
	gpg("--import", path)
	raw := gpg("--armor", "--export-secret-subkeys", hex.EncodeToString(e.PrimaryKey.Fingerprint))
	checkOffline(t, raw, pass)
}

func checkOffline(t *testing.T, raw, pass []byte) {
	t.Helper()
	if _, err := ParseProtected(raw, pass); err == nil {
		t.Fatal("dummy accepted as full key")
	}
	if _, err := ParseSubkeys(raw, []byte("wrong")); err == nil {
		t.Fatal("wrong password accepted")
	}
	e, err := ParseSubkeys(raw, pass)
	check(t, err)
	bin, err := Serialize(e, true)
	check(t, err)
	e, err = Load(bin)
	check(t, err)
	if !e.PrivateKey.Dummy() || e.PrivateKey.PrivateKey != nil {
		t.Fatal("dummy not preserved")
	}
	if _, err = ParseSubkeys(bin, pass); err == nil {
		t.Fatal("unprotected subkeys accepted")
	}
	if _, err = ExportProtected(e, pass); err == nil {
		t.Fatal("dummy exported")
	}
	if err = AddSubkey(e, "sign", 0); err == nil {
		t.Fatal("dummy used to certify")
	}
	if _, err = Revocation(e, "retired"); err == nil {
		t.Fatal("dummy used for revocation")
	}
	for _, key := range []func(time.Time, *packet.Config) (pgp.Key, bool){e.SigningKey, e.EncryptionKey} {
		k, ok := key(time.Now(), nil)
		if !ok || k.IsPrimary() || k.PrivateKey == nil || k.PrivateKey.Dummy() || k.PrivateKey.Encrypted || k.PrivateKey.PrivateKey == nil {
			t.Fatal("subkey unavailable")
		}
	}
	// Exercise both private subkeys after the storage round trip.
	msg := []byte("offline primary test")
	var ciphertext bytes.Buffer
	writer, err := pgp.Encrypt(&ciphertext, []*pgp.Entity{e}, nil, []*pgp.Entity{e}, nil, nil)
	check(t, err)
	_, err = writer.Write(msg)
	check(t, err)
	check(t, writer.Close())
	md, err := pgp.ReadMessage(&ciphertext, pgp.EntityList{e}, nil, nil)
	check(t, err)
	out, err := io.ReadAll(md.UnverifiedBody)
	check(t, err)
	if !bytes.Equal(out, msg) || !md.IsSigned || md.SignatureError != nil || md.Signature == nil {
		t.Fatal("subkey operation failed")
	}
}

func TestOffline(t *testing.T) {
	e := generate(t, "gnupg")
	pass := []byte("test")
	check(t, e.EncryptPrivateKeys(pass, &packet.Config{}))
	raw, err := Serialize(e, true)
	check(t, err)
	if _, err = ParseSubkeys(raw, pass); err == nil {
		t.Fatal("full key accepted as offline")
	}
	var pub bytes.Buffer
	check(t, e.PrimaryKey.Serialize(&pub))
	primary, err := packet.NewOpaqueReader(&pub).Next()
	check(t, err)
	primary.Tag = 5
	primary.Contents = append(primary.Contents, 254, 0, 101, 0, 'G', 'N', 'U', 1)
	rest := bytes.NewReader(raw)
	_, err = packet.NewOpaqueReader(rest).Next()
	check(t, err)
	var b bytes.Buffer
	check(t, primary.Serialize(&b))
	b.Write(raw[len(raw)-rest.Len():])
	checkOffline(t, b.Bytes(), pass)
}

func TestProtectedExport(t *testing.T) {
	pass := []byte("test export")
	for _, p := range []string{"gnupg", "pqc-hybrid", "pqc-high", "legacy-rsa"} {
		t.Run(p, func(t *testing.T) {
			e := generate(t, p)
			if p == "pqc-hybrid" {
				check(t, Rotate(e, p, 3600))
			}
			if _, err := ExportProtected(e, nil); err == nil {
				t.Fatal("allowed empty password")
			}
			wrapped, err := ExportProtected(e, pass)
			check(t, err)
			if e.PrivateKey.Encrypted || e.Subkeys[0].PrivateKey.Encrypted {
				t.Fatal("export mutated key")
			}
			pin := hex.EncodeToString(e.PrimaryKey.Fingerprint)
			check(t, CheckProtectedExport(wrapped, pin))
			if CheckProtectedExport(wrapped, "00"+pin) == nil || CheckProtectedExport(wrapped[:len(wrapped)/2], pin) == nil {
				t.Fatal("accepted wrong fingerprint or truncated export")
			}
			decoded, err := decodeArmor([]byte(wrapped), pgp.PrivateKeyType)
			check(t, err)
			op, err := packet.NewOpaqueReader(bytes.NewReader(decoded)).Next()
			check(t, err)
			var pub bytes.Buffer
			check(t, e.PrimaryKey.Serialize(&pub))
			pk, err := packet.NewOpaqueReader(&pub).Next()
			check(t, err)
			protection := op.Contents[len(pk.Contents):]
			if e.PrimaryKey.Version == 6 {
				if protection[0] != 253 || protection[2] != byte(packet.CipherAES256) || protection[3] != byte(packet.AEADModeGCM) || protection[5] != 4 {
					t.Fatal("expected AES-256-GCM and Argon2")
				}
			} else if protection[0] != 254 || protection[1] != byte(packet.CipherAES256) || protection[2] != 3 {
				t.Fatal("expected AES-256 and iterated S2K")
			}
			imported, err := ParseProtected([]byte(wrapped), pass)
			check(t, err)
			if !bytes.Equal(e.PrimaryKey.Fingerprint, imported.PrimaryKey.Fingerprint) {
				t.Fatal("fingerprint changed")
			}
		})
	}
}
func TestSingleSubkey(t *testing.T) {
	for _, p := range []string{"gnupg", "pqc-hybrid"} {
		e := generate(t, p)
		if err := AddSubkey(e, "invalid", 100); err == nil {
			t.Fatal("invalid usage accepted")
		}
		for _, usage := range []string{"sign", "encrypt"} {
			n := len(e.Subkeys)
			check(t, AddSubkey(e, usage, 300))
			if len(e.Subkeys) != n+1 {
				t.Fatal("wrong number of new keys")
			}
			choose := e.SigningKey
			if usage == "encrypt" {
				choose = e.EncryptionKey
			}
			k, ok := choose(time.Now(), nil)
			if !ok || seconds(k.SelfSignature) != 300 {
				t.Fatal("new key not selected")
			}
		}
	}
}
