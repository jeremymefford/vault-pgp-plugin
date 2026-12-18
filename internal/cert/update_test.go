package cert

import (
	"encoding/hex"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func publicBytes(t *testing.T, e *pgp.Entity) []byte {
	t.Helper()
	raw, err := Serialize(e, false)
	check(t, err)
	return raw
}

func TestDetachedRevocation(t *testing.T) {
	for profile := range suites {
		t.Run(profile, func(t *testing.T) {
			e := generate(t, profile)
			pub, err := Parse(publicBytes(t, e), false, nil)
			check(t, err)
			detached, err := Revocation(e, "key retired")
			check(t, err)
			if e.Revoked(time.Now()) || len(e.Revocations) != 0 {
				t.Fatal("revocation export changed key")
			}
			raw, err := decodeArmor([]byte(detached), pgp.PublicKeyType)
			check(t, err)
			changed := append([]byte(nil), raw...)
			changed[len(changed)-1] ^= 1
			for _, bad := range [][]byte{changed, append(append([]byte(nil), raw...), raw...), publicBytes(t, e)} {
				if ApplyRevocation(pub, bad) == nil {
					t.Fatal("accepted malformed revocation")
				}
			}
			if pub.Revoked(time.Now()) {
				t.Fatal("invalid input changed key")
			}
			check(t, ApplyRevocation(pub, []byte(detached)))
			check(t, ApplyRevocation(e, raw))
			if !pub.Revoked(time.Now()) || !e.Revoked(time.Now()) {
				t.Fatal("detached revocation ineffective")
			}
			if _, err = Parse(publicBytes(t, pub), false, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUpdate(t *testing.T) {
	for _, p := range []string{"pqc-hybrid", "pqc-high", "gnupg"} {
		t.Run(p, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := generate(t, p)
				raw := publicBytes(t, e)
				start, err := Parse(raw, false, nil)
				check(t, err)
				other := generate(t, p)
				if _, err = Update(start, publicBytes(t, other)); err == nil {
					t.Fatal("wrong primary")
				}
				detached, err := Revocation(other, "other")
				check(t, err)
				if ApplyRevocation(start, []byte(detached)) == nil {
					t.Fatal("wrong key revocation accepted")
				}
				if _, err = Update(e, raw); err == nil {
					t.Fatal("private key update")
				}
				if e.PrimaryKey.Version == 6 {
					sig, err := e.VerifyPrimaryKey(time.Now(), nil)
					check(t, err)
					if sig.PreferredCipherSuites[0] != [2]byte{byte(packet.CipherAES256), byte(packet.AEADModeGCM)} {
						t.Fatal("GCM not preferred")
					}
				}
				check(t, Expire(e, 7200))
				if _, err = Update(start, publicBytes(t, e)); err == nil {
					t.Fatal("conflicting signature with same time")
				}
				time.Sleep(time.Second)
				check(t, Expire(e, 7200))
				updated, err := Update(start, publicBytes(t, e))
				check(t, err)
				if _, err = Update(updated, raw); err == nil {
					t.Fatal("rollback")
				}
				check(t, AddIdentity(e, "Extra", ""))
				check(t, Rotate(e, p, 3600))
				unrevoked := publicBytes(t, e)
				added, err := Update(updated, unrevoked)
				check(t, err)
				if _, err = Update(added, publicBytes(t, updated)); err == nil {
					t.Fatal("accepted missing components")
				}
				if len(added.Subkeys) != 4 || len(start.Subkeys) != 2 {
					t.Fatal("rotation not merged correctly")
				}
				check(t, RevokeIdentity(e, "Extra"))
				fp := hex.EncodeToString(start.Subkeys[0].PublicKey.Fingerprint)
				check(t, Revoke(e, fp, "retired"))
				check(t, Revoke(e, "", "retired"))
				revoked, err := Update(added, publicBytes(t, e))
				check(t, err)
				preserved, err := Update(revoked, unrevoked)
				check(t, err)
				if !preserved.Revoked(time.Now()) || len(preserved.Identities["Extra"].Revocations) == 0 {
					t.Fatal("lost revocation")
				}
				for _, sub := range preserved.Subkeys {
					if hex.EncodeToString(sub.PublicKey.Fingerprint) == fp && len(sub.Revocations) == 0 {
						t.Fatal("lost subkey revocation")
					}
				}
			})
		})
	}
}
