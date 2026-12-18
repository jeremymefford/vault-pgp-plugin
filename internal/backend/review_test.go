package backend

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
	"github.com/jeremymefford/vault-pgp-plugin/internal/message"
)

type publicOnly struct{ logical.Storage }

func (s publicOnly) Get(ctx context.Context, path string) (*logical.StorageEntry, error) {
	if strings.HasPrefix(path, "private/") {
		return nil, errors.New("private storage read during public operation")
	}
	return s.Storage.Get(ctx, path)
}

func TestManifestUpgradeRecovery(t *testing.T) {
	b, s := setup(t)
	r := &request{store: s, ctx: t.Context()}
	e, err := cert.Generate("pqc-hybrid", "Old", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	k := &key{Schema: 1, Name: "demo", Kind: "managed", State: "active", Profile: "pqc-hybrid", Revision: 5}
	if err = k.setEntity(e); err != nil {
		t.Fatal(err)
	}
	k.advance("generate")
	if err = r.put("keys/demo", k); err != nil {
		t.Fatal(err)
	}
	ciphertext := call(t, b, s, write, "encrypt/demo", data{"plaintext": sample})["ciphertext"]
	response := call(t, b, s, write, "maintenance/rebuild", nil)
	if response["migrated"] != 1 {
		t.Fatal("missing migration")
	}
	upgraded, err := r.key("demo")
	if err != nil {
		t.Fatal(err)
	}
	if upgraded.Schema != 2 || upgraded.Revision != 5 || !upgraded.hasSecret() || len(upgraded.Secret) != 0 || len(upgraded.Public) != 0 {
		t.Fatal("material migration")
	}
	for _, path := range []string{"keys/demo", "export/public/demo", "inventory", "fingerprints/" + k.Fingerprint} {
		if call(t, b, publicOnly{s}, read, path, nil) == nil {
			t.Fatal(path)
		}
	}
	call(t, b, publicOnly{s}, write, "encrypt/demo", data{"plaintext": sample})
	if _, err = b.HandleRequest(t.Context(), &logical.Request{Storage: failingStore{s}, Operation: write, Path: "keys/demo/rotate"}); err == nil {
		t.Fatal("manifest write failure ignored")
	}
	if call(t, b, s, write, "maintenance/rebuild", nil)["migrated"] != 0 {
		t.Fatal("non-idempotent migration")
	}
	refs, err := s.List(t.Context(), "private/demo/")
	if err != nil || len(refs) != 1 {
		t.Fatal("unreferenced material retained")
	}
	if call(t, b, s, write, "decrypt/demo", data{"ciphertext": ciphertext})["plaintext"] != sample {
		t.Fatal("original material lost")
	}
	call(t, b, s, write, "keys/demo/rotate-primary", nil)
	if len(call(t, b, s, read, "fingerprints/"+k.Fingerprint, nil)["matches"].([]data)) != 0 {
		t.Fatal("stale index entry visible")
	}
	if call(t, b, s, write, "recover/demo", data{"ciphertext": ciphertext, "generation": 1, "expected_fingerprint": k.Fingerprint})["plaintext"] != sample {
		t.Fatal("history unavailable")
	}
	call(t, b, s, write, "keys/demo/retire-primary", data{"revision": 6, "generation": 1, "expected_fingerprint": k.Fingerprint})
	if entry, err := s.Get(t.Context(), "private/demo/"+refs[0]); err != nil || entry != nil {
		t.Fatal("retired private blob remains")
	}
}

func TestPolicyEnforcementAcrossRoutes(t *testing.T) {
	b, s := setup(t)
	route := "config/crypto-policy"
	for _, v := range []data{{"allow_mixed_recipients": true}, {"allow_classical_fallback": true}, {"max_plaintext_bytes": 0}, {"default_profile": "gnupg"}, {"max_bulk_certificates": 51}, {"minimum_symmetric_cipher": "AES128"}, {"require_pqc_signatures": false}} {
		rejectGroup(t, b, s, route, v)
	}
	call(t, b, s, write, route, data{"recovery_only_profiles": []string{}, "pqc_mode": "permissive", "default_profile": "pqc-high", "revision": 0})
	legacy := call(t, b, s, write, "keys/old", data{"profile": "gnupg"})
	ct := call(t, b, s, write, "encrypt/old", data{"plaintext": sample})
	call(t, b, s, write, route, data{"allow_legacy_encryption": false, "require_pqc_signatures": true, "max_plaintext_bytes": 4, "max_recipients": 1, "revision": 1})
	rejectGroup(t, b, s, "encrypt/old", data{"plaintext": sample})
	rejectGroup(t, b, s, "sign-cleartext/old", data{"input": sample})
	rejectGroup(t, b, s, "batch/encrypt/old", data{"batch_input": []any{data{"plaintext": sample}}})
	if call(t, b, s, write, "decrypt/old", data{"ciphertext": ct["ciphertext"]})["plaintext"] != sample {
		t.Fatal("permitted migration")
	}
	for _, name := range []string{"a", "b"} {
		if call(t, b, s, write, "keys/"+name, nil)["profile"] != "pqc-high" {
			t.Fatal("default profile ignored")
		}
	}
	call(t, b, s, write, "keyrings/g", data{"recipients": "a,b"})
	rejectGroup(t, b, s, "encrypt-keyring/g", data{"plaintext": sample})
	rejectGroup(t, b, s, "encrypt/a", data{"plaintext": "MTIzNDU="})
	call(t, b, s, write, "config", data{"pqc_mode": "preferred"})
	rejectGroup(t, b, s, "encrypt/old", data{"plaintext": sample})
	call(t, b, s, write, route, data{"allow_legacy_decryption": false})
	rejectGroup(t, b, s, "recover/old", data{"expected_fingerprint": legacy["fingerprint"], "ciphertext": ct["ciphertext"]})
}

func TestRingStagingAndSignatureThreshold(t *testing.T) {
	b, s := setup(t)
	r := &request{store: s, ctx: t.Context()}
	var all []*pgp.Entity
	for _, name := range []string{"a", "b", "c"} {
		call(t, b, s, write, "keys/"+name, nil)
		k, err := r.key(name)
		if err != nil {
			t.Fatal(err)
		}
		e, err := k.entity(true)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, e)
	}
	call(t, b, s, write, "keyrings/authorized", data{"signers": "a,b", "default_signer": "a", "recipients": "c"})
	call(t, b, s, write, "roles/multi", data{"keyring": "authorized", "use_default_signer": true, "decryption_key": "c", "minimum_valid_signatures": 2})
	single := call(t, b, s, write, "sign-encrypt/multi", data{"plaintext": sample})
	rejectGroup(t, b, s, "decrypt-verify/multi", data{"ciphertext": single["ciphertext"]})
	for i, senders := range [][]*pgp.Entity{all[:2], {all[0], all[0]}, {all[0], all[2]}} {
		input, _ := base64.StdEncoding.DecodeString(sample)
		var out bytes.Buffer
		w, err := pgp.Encrypt(&out, all[2:], nil, senders, nil, &packet.Config{DefaultCipher: packet.CipherAES256})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(input); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		value := data{"ciphertext": base64.StdEncoding.EncodeToString(out.Bytes()), "format": "binary"}
		if i == 0 {
			if call(t, b, s, write, "decrypt-verify/multi", value)["plaintext"] != sample {
				t.Fatal("threshold failed")
			}
		} else {
			rejectGroup(t, b, s, "decrypt-verify/multi", value)
		}
	}
	arm := call(t, b, s, read, "keyrings/authorized/export", nil)["public_key"]
	staged := call(t, b, s, write, "keyrings/dest/import", data{"public_key": arm})
	fp := staged["fingerprints"].([]string)[0]
	rejectGroup(t, b, s, "encrypt-keyring/dest", data{"plaintext": sample})
	rejectGroup(t, b, s, "keyrings/dest/members/"+fp, data{"usage": "encrypt"})
	call(t, b, s, write, "keys/"+fp+"/approve", data{"expected_fingerprint": fp})
	call(t, b, s, write, "keyrings/dest/members/"+fp, data{"usage": "encrypt"})
	call(t, b, s, write, "encrypt-keyring/dest", data{"plaintext": sample})
	if len(call(t, b, s, read, "keyrings/dest/changes", nil)["changes"].([]ringChange)) != 2 {
		t.Fatal("membership history lost")
	}
}

func FuzzArmorRoundtrip(f *testing.F) {
	f.Add([]byte("payload"), true)
	f.Add([]byte{0, 10, 13, 255}, false)
	f.Fuzz(func(t *testing.T, raw []byte, signature bool) {
		if len(raw) == 0 || len(raw) > 1<<16 {
			return
		}
		arm, err := message.Encode(raw, signature, false)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := message.Decode(arm, signature)
		if err != nil || !bytes.Equal(decoded, raw) {
			t.Fatalf("armor roundtrip %v", err)
		}
	})
}

func TestPortableRotationLimit(t *testing.T) {
	b, s := setup(t)
	fp := call(t, b, s, write, "keys/portable", data{"exportable": true})["fingerprint"]
	for i := 1; i < 7; i++ {
		call(t, b, s, write, "keys/portable/rotate", nil)
	}
	rejectGroup(t, b, s, "keys/portable/rotate", nil)
	if call(t, b, s, read, "keys/portable", nil)["generation"] != 7 {
		t.Fatal("failed rotation advanced generation")
	}
	call(t, b, s, write, "export/private/portable", data{"expected_fingerprint": fp, "passphrase": "test-only-export-passphrase"})
	call(t, b, s, write, "keys/portable/rotate-primary", nil)
}

func TestStagingCapacityBeforeCommit(t *testing.T) {
	b, s := setup(t)
	r := request{store: s, ctx: t.Context()}
	g := ring{ID: newRingID(), Revision: 1, Staged: make([]string, 50)}
	if err := r.put("keyrings/full", &g); err != nil {
		t.Fatal(err)
	}
	fp := call(t, b, s, write, "keys/input", nil)["fingerprint"].(string)
	pub := call(t, b, s, read, "export/public/input", nil)["public_key"]
	rejectGroup(t, b, s, "keyrings/full/import", data{"public_key": pub})
	if rec, err := s.Get(t.Context(), "keys/"+fp); err != nil || rec != nil {
		t.Fatal("capacity refusal wrote pending record")
	}
}

func TestExpiredRecipient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, s := setup(t)
		call(t, b, s, write, "keys/short", data{"expiration": "1h"})
		call(t, b, s, write, "keyrings/short", data{"recipients": "short"})
		call(t, b, s, write, "encrypt-keyring/short", data{"plaintext": sample})
		time.Sleep(2 * time.Hour)
		if call(t, b, s, read, "keys/short", nil)["expired"] != true {
			t.Fatal("expiry missing")
		}
		for _, op := range []string{"encrypt/short", "encrypt-keyring/short"} {
			rejectGroup(t, b, s, op, data{"plaintext": sample})
		}
		call(t, b, s, write, "keys/short/expire", data{"expiration": "24h"})
		call(t, b, s, write, "encrypt-keyring/short", data{"plaintext": sample})
	})
}
