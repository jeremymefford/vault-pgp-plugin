package backend

import (
	"context"
	"slices"
	"strings"
	"testing"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/hashicorp/vault/sdk/logical"
)

func rejectGroup(t *testing.T, b logical.Backend, s logical.Storage, path string, input data) {
	t.Helper()
	res, err := b.HandleRequest(t.Context(), &logical.Request{Storage: s, Operation: write, Path: path, Data: input})
	if err != nil || res == nil || !res.IsError() {
		t.Fatalf("%s: expected validation error, got %v, %v", path, res, err)
	}
}

func TestGroupPins(t *testing.T) {
	b, s := setup(t)
	for _, name := range []string{"alice", "bob"} {
		call(t, b, s, write, "keys/"+name, data{"name_real": name})
	}
	r := &request{ctx: context.Background(), store: s, config: config{Mode: "required"}}
	binding := data{"signing_key": "bob", "decryption_key": "bob", "keyring": "team"}
	members := data{"recipients": "alice", "signers": "alice", "decryptors": "alice"}
	call(t, b, s, write, "keyrings/team", members)
	call(t, b, s, write, "roles/send", binding)
	v, err := r.role("send")
	if err != nil || v.SigningKey.Name != "bob" || v.DecryptionKey.Name != "bob" {
		t.Fatalf("role: %+v %v", v, err)
	}
	if _, err = r.resolve(v.SigningKey, true); err != nil {
		t.Fatal(err)
	}
	rejectGroup(t, b, s, "keyrings/team", data{"revision": 0, "recipients": "bob"})
	rejectGroup(t, b, s, "roles/send", data{"revision": 0, "signing_key": "alice"})
	if _, err = r.role("send"); err != nil {
		t.Fatal(err)
	}
	call(t, b, s, remove, "keyrings/team", nil)
	if _, err = r.role("send"); err == nil {
		t.Fatal("missing ring")
	}
	call(t, b, s, write, "keyrings/team", members)
	if _, err = r.role("send"); err == nil {
		t.Fatal("recreated ring")
	}
	call(t, b, s, write, "roles/send", binding)
	call(t, b, s, write, "keyrings/team", data{"signers": "alice", "revision": 1})
	if _, err = r.role("send"); err == nil {
		t.Fatal("replaced ring")
	}
	call(t, b, s, write, "roles/send", binding)
	if _, err = r.role("send"); err != nil {
		t.Fatal(err)
	}
	call(t, b, s, write, "keys/alice/disable", nil)
	if _, err = r.ring("team"); err == nil {
		t.Fatal("disabled member")
	}
	call(t, b, s, write, "keys/alice/enable", nil)
	call(t, b, s, write, "keys/alice/rotate", nil)
	if _, err = r.role("send"); err != nil {
		t.Fatal(err)
	}
	call(t, b, s, write, "keys/alice/rotate-primary", data{"name_real": "alice"})
	if _, err = r.role("send"); err == nil {
		t.Fatal("primary fingerprint changed")
	}
}

func TestGroupValidationAndExport(t *testing.T) {
	b, s := setup(t)
	call(t, b, s, write, "keys/a", data{"name_real": "a"})
	call(t, b, s, write, "keys/b", data{"name_real": "b"})
	for _, input := range []data{{}, {"recipients": "a,a"}, {"decryptors": "missing"}, {"signers": "../a"}, {"recipients": strings.Repeat("a,", 32) + "b"}} {
		rejectGroup(t, b, s, "keyrings/team", input)
	}
	for _, input := range []data{{}, {"keyring": "missing"}, {"decryption_key": "missing"}, {"signing_key": "../a"}} {
		rejectGroup(t, b, s, "roles/send", input)
	}
	call(t, b, s, write, "keyrings/team", data{"recipients": []string{"b", "a"}, "signers": "a", "decryptors": "b"})
	if out := call(t, b, s, read, "keyrings/team/pqc-status", nil); out["pqc"] != true || out["current"] != true {
		t.Fatal(out)
	}
	first := call(t, b, s, read, "keyrings/team/export", nil)
	second := call(t, b, s, read, "keyrings/team/export", nil)
	if first["public_key"] != second["public_key"] {
		t.Fatal("unstable export")
	}
	fingerprints := first["fingerprints"].([]string)
	if len(fingerprints) != 2 || !slices.IsSorted(fingerprints) {
		t.Fatal(fingerprints)
	}
	pub, err := pgp.ReadArmoredKeyRing(strings.NewReader(first["public_key"].(string)))
	if err != nil || len(pub) != 2 {
		t.Fatalf("export: %d %v", len(pub), err)
	}
	for i, e := range pub {
		if e.PrivateKey != nil || fingerprint(e) != fingerprints[i] {
			t.Fatal("unexpected certificate")
		}
		for _, sub := range e.Subkeys {
			if sub.PrivateKey != nil {
				t.Fatal("private subkey")
			}
		}
	}
}

func TestPublicAndClassicalBindings(t *testing.T) {
	b, s := setup(t)
	call(t, b, s, write, "keys/local", data{"name_real": "local"})
	pub := call(t, b, s, read, "export/public/local", nil)
	call(t, b, s, write, "import/public/partner", data{"public_key": pub["public_key"]})
	rejectGroup(t, b, s, "keyrings/team", data{"signers": "partner"})
	call(t, b, s, write, "keys/partner/approve", data{"expected_fingerprint": pub["fingerprint"]})
	call(t, b, s, write, "keyrings/team", data{"signers": "partner", "recipients": "partner"})
	rejectGroup(t, b, s, "keyrings/team", data{"recipients": "local,partner"})
	rejectGroup(t, b, s, "keyrings/team", data{"decryptors": "partner"})
	rejectGroup(t, b, s, "roles/send", data{"signing_key": "partner"})
	rejectGroup(t, b, s, "roles/send", data{"decryption_key": "partner"})

	call(t, b, s, write, "config/crypto-policy", data{"recovery_only_profiles": []string{}, "pqc_mode": "permissive"})
	call(t, b, s, write, "keys/legacy", data{"profile": "gnupg"})
	call(t, b, s, write, "keyrings/old", data{"recipients": "legacy"})
	call(t, b, s, write, "config", data{"pqc_mode": "required"})
	rejectGroup(t, b, s, "roles/send", data{"keyring": "old"})
	rejectGroup(t, b, s, "roles/send", data{"signing_key": "legacy"})
	if out := call(t, b, s, read, "keyrings/old/pqc-status", nil); out["pqc"] != false {
		t.Fatal(out)
	}
}

func TestMemberChange(t *testing.T) {
	b, s := setup(t)
	for _, name := range []string{"a", "b"} {
		call(t, b, s, write, "keys/"+name, data{"email": name + "@example.test"})
	}
	call(t, b, s, write, "keyrings/team", data{"recipients": "a"})
	call(t, b, s, write, "keyrings/team/members/b", data{"usage": "verify,decrypt", "revision": 1})
	if out := call(t, b, s, write, "keyrings/team/search", data{"query": "B@example.test"}); len(out["matches"].([]data)) != 1 {
		t.Fatal("search")
	}
	rejectGroup(t, b, s, "keyrings/team/members/b", data{"usage": "invalid"})
	rejectGroup(t, b, s, "keyrings/team/members/b", data{"usage": "verify", "revision": 1})
	call(t, b, s, remove, "keyrings/team/members/b", nil)
	if out := call(t, b, s, read, "keyrings/team", nil); out["revision"] != 3 || len(out["decryptors"].([]string)) != 0 {
		t.Fatal("unexpected membership")
	}
}
