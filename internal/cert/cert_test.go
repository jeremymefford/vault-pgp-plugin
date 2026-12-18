package cert

import (
	"encoding/hex"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func generate(t *testing.T, profile string) *pgp.Entity {
	t.Helper()
	e, err := Generate(profile, "Test", "test@example.org", 0, 3600)
	check(t, err)
	return e
}

func TestProfiles(t *testing.T) {
	for profile := range suites {
		t.Run(profile, func(t *testing.T) {
			e := generate(t, profile)
			raw, err := Serialize(e, true)
			check(t, err)
			e, err = Parse(raw, true, nil)
			check(t, err)
			p, err := Profile(e)
			check(t, err)
			if p != profile {
				t.Fatal(p)
			}
			now := time.Now()
			primary, err := e.VerifyPrimaryKey(now, nil)
			check(t, err)
			if primary.FlagSign || !primary.FlagCertify {
				t.Fatal("incorrect primary flags")
			}
			oldSign, ok := e.SigningKey(now, nil)
			if !ok || oldSign.IsPrimary() {
				t.Fatal("missing signing subkey")
			}
			oldEnc, ok := e.EncryptionKey(now, nil)
			if !ok || oldEnc.IsPrimary() {
				t.Fatal("missing encryption subkey")
			}
			check(t, AddIdentity(e, "Other", "other@example.org"))
			if profile != "legacy-rsa" {
				check(t, Rotate(e, profile, 3600))
				newSign, ok := e.SigningKey(time.Now(), nil)
				if !ok || newSign.PublicKey.KeyId == oldSign.PublicKey.KeyId {
					t.Fatal("signing key not rotated")
				}
				newEnc, ok := e.EncryptionKey(time.Now(), nil)
				if !ok || newEnc.PublicKey.KeyId == oldEnc.PublicKey.KeyId {
					t.Fatal("encryption key not rotated")
				}
			}
			check(t, Revoke(e, hex.EncodeToString(oldSign.PublicKey.Fingerprint), "superseded"))
			check(t, Revoke(e, "", "retired"))
			a, err := Armor(e)
			check(t, err)
			pub, err := Parse([]byte(a), false, nil)
			check(t, err)
			if !pub.Revoked(time.Now()) || pub.PrivateKey != nil || len(pub.Identities) != 2 {
				t.Fatal("bad public export")
			}
		})
	}
}

func TestEncrypted(t *testing.T) {
	for _, profile := range []string{"gnupg", "pqc-hybrid"} {
		t.Run(profile, func(t *testing.T) {
			e := generate(t, profile)
			password := []byte("test-only")
			check(t, e.EncryptPrivateKeys(password, &packet.Config{}))
			raw, err := Serialize(e, true)
			check(t, err)
			if _, err = Parse(raw, true, []byte("wrong")); err == nil {
				t.Fatal("accepted incorrect passphrase")
			}
			e, err = Parse(raw, true, password)
			check(t, err)
			if e.PrivateKey.Encrypted {
				t.Fatal("locked")
			}
		})
	}
}

func TestRenew(t *testing.T) {
	for _, p := range []string{"pqc-high", "gnupg", "pqc-hybrid"} {
		t.Run(p, func(t *testing.T) {
			e := generate(t, p)
			check(t, AddIdentity(e, "Temp", ""))
			check(t, RevokeIdentity(e, "Temp"))
			check(t, Rotate(e, p, 3600))
			for _, lifetime := range []uint32{7200, 0} {
				check(t, Expire(e, lifetime))
				raw, err := Serialize(e, true)
				check(t, err)
				e, err = Parse(raw, true, nil)
				check(t, err)
				now := time.Now()
				if _, err = e.Identities["Temp"].Verify(now, nil); err == nil {
					t.Fatal("revocation lost")
				}
				sig, err := e.VerifyPrimaryKey(now, nil)
				check(t, err)
				if seconds(sig) != lifetime {
					t.Fatal("incorrect primary lifetime")
				}
				s, ok := e.SigningKey(now, nil)
				if !ok {
					t.Fatal("missing signing key")
				}
				k, ok := e.EncryptionKey(now, nil)
				if !ok {
					t.Fatal("missing encryption key")
				}
				for _, key := range []pgp.Key{s, k} {
					secs := seconds(key.SelfSignature)
					if lifetime == 0 && secs != 0 || lifetime != 0 && key.PublicKey.CreationTime.Unix()+int64(secs) != e.PrimaryKey.CreationTime.Unix()+int64(lifetime) {
						t.Fatal("incorrect subkey lifetime")
					}
				}
			}
		})
	}
}

func seconds(sig *packet.Signature) uint32 {
	if sig.KeyLifetimeSecs == nil {
		return 0
	}
	return *sig.KeyLifetimeSecs
}

func TestStrictImport(t *testing.T) {
	e := generate(t, "pqc-hybrid")
	raw, err := Serialize(e, false)
	check(t, err)
	secret, err := Serialize(e, true)
	check(t, err)
	a, err := Armor(e)
	check(t, err)
	changed := append([]byte(nil), raw...)
	changed[len(changed)-1] ^= 1
	for name, data := range map[string][]byte{
		"multiple":       append(append([]byte(nil), raw...), raw...),
		"truncated":      raw[:len(raw)-1],
		"trailing":       append(raw, 0xc2),
		"secret":         secret,
		"bad binding":    changed,
		"multiple armor": []byte(a + "\n" + a),
		"trailing armor": []byte(a + "x"),
	} {
		if _, err = Parse(data, false, nil); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	if _, err = Parse(raw, true, nil); err == nil {
		t.Fatal("accepted public key as private")
	}
	if err = Rotate(e, "gnupg", 0); err == nil {
		t.Fatal("changed profile")
	}
	other := generate(t, "gnupg")
	e.Subkeys = append(e.Subkeys, other.Subkeys[0])
	if _, err = Profile(e); err == nil {
		t.Fatal("mixed key profile")
	}
}

func TestKDFLimits(t *testing.T) {
	iterated := make([]byte, 11)
	iterated[0] = 3
	iterated[10] = 255
	n, err := s2kCost(iterated)
	check(t, err)
	if n != 65011712 {
		t.Fatal(n)
	}
	argon := make([]byte, 20)
	argon[0], argon[17], argon[18], argon[19] = 4, 3, 4, 16
	n, err = s2kCost(argon)
	check(t, err)
	if n != 3*64<<20 {
		t.Fatal(n)
	}
	for field, value := range map[int]byte{17: 5, 18: 9, 19: 17} {
		invalid := append([]byte(nil), argon...)
		invalid[field] = value
		if _, err = s2kCost(invalid); err == nil {
			t.Fatal("accepted excessive KDF work")
		}
	}
}

func TestRotationTie(t *testing.T) {
	for _, p := range []string{"gnupg", "pqc-hybrid", "pqc-high", "legacy-rsa"} {
		t.Run(p, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := generate(t, p)
				old := map[uint64]bool{}
				for _, sub := range e.Subkeys {
					old[sub.PublicKey.KeyId] = true
				}
				check(t, Rotate(e, p, 3600))
				raw, err := Serialize(e, false)
				check(t, err)
				pub, err := Parse(raw, false, nil)
				check(t, err)
				sign, ok := pub.SigningKey(time.Now(), nil)
				if !ok || sign.IsPrimary() || old[sign.PublicKey.KeyId] {
					t.Fatal("wrong signing key on tie")
				}
				enc, ok := pub.EncryptionKey(time.Now(), nil)
				if !ok || enc.IsPrimary() || old[enc.PublicKey.KeyId] {
					t.Fatal("wrong encryption key on tie")
				}
			})
		})
	}
}

func TestArgon2(t *testing.T) {
	e := generate(t, "pqc-hybrid")
	password := []byte("test only")
	config := &packet.Config{AEADConfig: &packet.AEADConfig{}, S2KConfig: &s2k.Config{
		S2KMode:      s2k.Argon2S2K,
		Argon2Config: &s2k.Argon2Config{Memory: 1024, NumberOfPasses: 1, DegreeOfParallelism: 1},
	}}
	check(t, e.EncryptPrivateKeys(password, config))
	raw, err := Serialize(e, true)
	check(t, err)
	_, err = Parse(raw, true, password)
	check(t, err)
}
