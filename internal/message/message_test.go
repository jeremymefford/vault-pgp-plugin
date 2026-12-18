package message

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func entity(t *testing.T, a packet.PublicKeyAlgorithm) *pgp.Entity {
	t.Helper()
	c := config()
	c.Algorithm = a
	if compositeSigner(a) {
		c.V6Keys = true
		c.AEADConfig = &packet.AEADConfig{}
	}
	e, err := pgp.NewEntity("test", "", "", c)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.AddSigningSubkey(c); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRoundTrip(t *testing.T) {
	for _, a := range []packet.PublicKeyAlgorithm{packet.PubKeyAlgoMldsa65Ed25519, packet.PubKeyAlgoMldsa87Ed448, packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoRSA} {
		t.Run(fmt.Sprint(a), func(t *testing.T) {
			e := entity(t, a)
			ring := []*pgp.Entity{e}
			strict := compositeSigner(a)
			data := []byte("test\x00\xff")
			ct, err := Encrypt(ring, e, data, strict)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Decrypt(ring, ring, ct, strict, true)
			if err != nil || !bytes.Equal(data, res.Plaintext) || !res.Signed || !res.Verified || res.Recipient != fingerprint(e) || res.Signer != fingerprint(e) {
				t.Fatalf("decrypt %+v %v", res, err)
			}
			sig, err := Sign(e, data, strict)
			if err != nil {
				t.Fatal(err)
			}
			res, err = Verify(ring, data, sig, strict)
			if err != nil || !res.Verified || res.Signer != fingerprint(e) {
				t.Fatalf("verify %+v %v", res, err)
			}
			if _, err = Verify(ring, nil, sig, strict); err == nil {
				t.Fatal("wrong data")
			}
			if _, err = Verify(ring, data, append(sig, sig...), strict); err == nil {
				t.Fatal("duplicate signature")
			}
			if !strict {
				if _, err = Verify(ring, data, sig, true); err == nil {
					t.Fatal("classical signature")
				}
				if _, err = Sign(e, data, true); err == nil {
					t.Fatal("classical signer")
				}
				if _, err = Encrypt(ring, nil, data, true); err == nil {
					t.Fatal("classical recipient")
				}
				if _, err = Decrypt(ring, nil, ct, true, false); err == nil {
					t.Fatal("classical envelope")
				}
			}
		})
	}
}

func TestTrustAndIntegrity(t *testing.T) {
	a, b := entity(t, packet.PubKeyAlgoMldsa65Ed25519), entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	keys, trusted := []*pgp.Entity{a}, []*pgp.Entity{b}
	data := []byte("hello")
	ct, err := Encrypt(keys, b, data, true)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := Decrypt(keys, nil, ct, true, false); err != nil || res.Verified || !res.Signed || res.Signer != "" {
		t.Fatalf("unknown signer %+v %v", res, err)
	}
	if res, err := Decrypt(keys, trusted, ct, true, true); err != nil || !res.Verified {
		t.Fatalf("trusted signer %+v %v", res, err)
	}
	reject := func(k, tr []*pgp.Entity, msg []byte, required bool) {
		t.Helper()
		if res, err := Decrypt(k, tr, msg, true, required); err == nil || res != nil {
			t.Fatal("unexpected result")
		}
	}
	reject(keys, nil, ct, true)
	reject(trusted, keys, ct, false)
	reject(keys, trusted, ct[:len(ct)-1], false)
	reject(keys, trusted, append(ct, 0), false)
	ct[len(ct)-1] ^= 1
	reject(keys, trusted, ct, false)
	unsigned, err := Encrypt(keys, nil, data, true)
	if err != nil {
		t.Fatal(err)
	}
	reject(keys, trusted, unsigned, true)
	self, err := Encrypt(keys, a, data, true)
	if err != nil {
		t.Fatal(err)
	}
	reject(keys, trusted, self, true)
}

func TestArmor(t *testing.T) {
	for _, sig := range []bool{false, true} {
		raw := bytes.Repeat([]byte("abcd"), 123)
		s, err := Encode(raw, sig, false)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Decode(s, sig)
		if err != nil || !bytes.Equal(b, raw) {
			t.Fatal(err)
		}
		if _, err = Decode(s, !sig); err == nil {
			t.Fatal("type")
		}
		if _, err = Decode(s+s, sig); err == nil {
			t.Fatal("extra armor")
		}
	}
}

func TestBoundsAndRecipientPolicy(t *testing.T) {
	e := entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	ring := []*pgp.Entity{e}
	classical := entity(t, packet.PubKeyAlgoEdDSA)
	mixed := []*pgp.Entity{e, classical}
	if _, err := Encrypt(mixed, nil, nil, true); err == nil {
		t.Fatal("classical second recipient")
	}
	msg, err := Encrypt(mixed, nil, []byte("hello"), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(ring, nil, msg, true, false); err == nil {
		t.Fatal("mixed message")
	}
	if _, err := Encrypt(make([]*pgp.Entity, maxRecipients+1), nil, nil, true); err == nil {
		t.Fatal("recipient count")
	}
	oversized := make([]byte, maxPlaintext+1)
	if _, err := Encrypt(ring, nil, oversized, true); err == nil {
		t.Fatal("oversized input")
	}
	if _, err := Sign(e, oversized, true); err == nil {
		t.Fatal("oversized signature input")
	}
	if _, err := Decrypt(ring, nil, make([]byte, maxMessage+1), true, false); err == nil {
		t.Fatal("oversized ciphertext")
	}
	var b bytes.Buffer
	w, err := pgp.Encrypt(&b, ring, nil, nil, nil, config())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(oversized); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if res, err := Decrypt(ring, nil, b.Bytes(), true, false); err == nil || res != nil {
		t.Fatal("oversized plaintext")
	}
	ct, err := Encrypt(ring, nil, oversized[:maxPlaintext], true)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := Decrypt(ring, nil, ct, true, false); err != nil || len(res.Plaintext) != maxPlaintext {
		t.Fatal("at limit", err)
	}
}

func TestInspectionAndRevocation(t *testing.T) {
	e := entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	keys := []*pgp.Entity{e}
	ct, err := Encrypt(keys, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(ct)
	if err != nil || info["cipher"] != "AES-256" || info["protection"] != "SEIPDv2" || info["authenticated"] != false {
		t.Fatal(info, err)
	}
	if _, err = Decrypt(keys, nil, ct, true, false); err != nil {
		t.Fatal(err)
	}
	if err = e.Subkeys[0].Revoke(packet.KeyCompromised, "test", config()); err != nil {
		t.Fatal(err)
	}
	if res, err := Decrypt(keys, nil, ct, true, false); err == nil || res != nil {
		t.Fatal("revoked key")
	}
}

func TestEverySignatureRequired(t *testing.T) {
	e := entity(t, packet.PubKeyAlgoMldsa65Ed25519)
	keys := []*pgp.Entity{e}
	signers := []*pgp.Entity{entity(t, packet.PubKeyAlgoMldsa65Ed25519), entity(t, packet.PubKeyAlgoMldsa65Ed25519)}
	var b bytes.Buffer
	w, err := pgp.Encrypt(&b, keys, nil, signers, nil, config())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = Decrypt(keys, signers, b.Bytes(), true, true); err != nil {
		t.Fatal(err)
	}
	if res, err := Decrypt(keys, signers[:1], b.Bytes(), true, true); err == nil || res != nil {
		t.Fatal("unknown extra signer")
	}
}
