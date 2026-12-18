package backend

import (
	"bytes"
	"context"
	"crypto/fips140"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

const sample = "AP8NCg=="

func TestFIPSOnlyGuard(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("run with GODEBUG=fips140=only")
	}
	if _, err := Factory(t.Context(), logical.TestBackendConfig()); err == nil {
		t.Fatal("unsupported provider mounted")
	}
}

func TestCompositeFlow(t *testing.T) {
	b, s := setup(t)
	do := func(path string, d data) data { return call(t, b, s, write, path, d) }
	deny := func(path string, d data) { rejectGroup(t, b, s, path, d) }
	if call(t, b, s, read, "config", nil)["pqc_mode"] != "required" {
		t.Fatal("unsafe default")
	}
	deny("keys/classic", data{"profile": "gnupg"})
	alice := do("keys/alice", data{"name_real": "Alice", "expiration": "30d"})
	if alice["profile"] != "pqc-hybrid" || alice["expires"].(int64) <= time.Now().Unix() {
		t.Fatal("defaults or expiry")
	}
	do("keys/bob", data{"profile": "pqc-high"})
	do("keys/eve", nil)
	deny("keys/alice", nil)
	deny("encrypt/alice", data{"name": "eve", "plaintext": sample})
	deny("encrypt/alice", data{"plaintext": sample, "recipients": "eve"})
	deny("encrypt/alice", data{"plaintext": "not base64!"})
	do("keyrings/group", data{"recipients": "alice,bob", "signers": "alice", "decryptors": "bob"})
	do("roles/job", data{"keyring": "group", "signing_key": "alice", "decryption_key": "bob"})
	encrypted := do("sign-encrypt/job", data{"plaintext": sample, "format": "binary"})
	ct := data{"ciphertext": encrypted["ciphertext"], "format": "binary"}
	info := do("inspect/message", ct)
	if info["authenticated"] != false || info["cipher"] != "AES-256" || info["aead_mode"] != "GCM" || len(info["recipients"].([]map[string]any)) != 2 {
		t.Fatal(info)
	}
	for _, path := range []string{"decrypt/alice", "decrypt/bob", "decrypt-keyring/group", "decrypt-verify/job"} {
		out := do(path, ct)
		if out["plaintext"] != sample || out["pqc_policy_enforced"] != true {
			t.Fatal(path)
		}
		if path == "decrypt-verify/job" && (out["verified"] != true || out["signer"] != alice["fingerprint"]) {
			t.Fatal("signature policy")
		}
	}
	deny("decrypt/eve", ct)
	deny("reencrypt/job", ct)
	raw, _ := base64.StdEncoding.DecodeString(ct["ciphertext"].(string))
	raw[len(raw)-1] ^= 1
	deny("decrypt/bob", data{"format": "binary", "ciphertext": base64.StdEncoding.EncodeToString(raw)})
	unsigned := do("encrypt-keyring/group", data{"plaintext": sample})
	deny("decrypt-verify/job", data{"ciphertext": unsigned["ciphertext"]})
	sign := do("sign/alice", data{"input": sample})
	verify := data{"signature": sign["signature"], "input": sample}
	if do("verify-keyring/group", verify)["valid"] != true || do("verify/eve", verify)["valid"] != false {
		t.Fatal("unexpected signer")
	}
	updated := do("keys/alice/rotate", data{"revision": 1})
	if updated["fingerprint"] != alice["fingerprint"] || updated["generation"] != 2 {
		t.Fatal("rotation")
	}
	deny("keys/alice/rotate", data{"revision": 1})
	if do("decrypt/alice", ct)["plaintext"] != sample || do("verify/alice", verify)["valid"] != true {
		t.Fatal("loss of historical data")
	}
	do("keys/alice/disable", nil)
	deny("sign/alice", data{"input": sample})
	deny("encrypt-keyring/group", data{"plaintext": sample})
	do("keys/alice/enable", nil)
	do("keys/alice/rotate-primary", data{"name_real": "Alice 2"})
	deny("decrypt/alice", ct)
	deny("sign-encrypt/job", data{"plaintext": sample})
	ct["generation"] = 1
	ct["expected_fingerprint"] = alice["fingerprint"]
	if do("recover/alice", ct)["plaintext"] != sample {
		t.Fatal("primary recovery failed")
	}
}

func TestMigrationAndRevocation(t *testing.T) {
	b, s := setup(t)
	do := func(path string, d data) data { return call(t, b, s, write, path, d) }
	do("config/crypto-policy", data{"recovery_only_profiles": []string{}, "pqc_mode": "permissive"})
	classic := do("keys/old", data{"profile": "gnupg"})
	current := do("keys/new", nil)
	do("keyrings/mixed", data{"recipients": "new,old"})
	rejectGroup(t, b, s, "encrypt-keyring/mixed", data{"plaintext": sample})
	do("keyrings/next", data{"recipients": "new"})
	do("roles/migrate", data{"keyring": "next", "decryption_key": "old"})
	legacy := do("encrypt/old", data{"plaintext": sample})
	migrated := do("reencrypt/migrate", data{"ciphertext": legacy["ciphertext"]})
	if migrated["plaintext"] != nil || migrated["pqc_policy_enforced"] != true || migrated["source_pqc_policy_enforced"] != false {
		t.Fatal("incorrect migration result")
	}
	do("keyrings/prev", data{"recipients": "old"})
	do("roles/downgrade", data{"keyring": "prev", "decryption_key": "new"})
	rejectGroup(t, b, s, "reencrypt/downgrade", data{"ciphertext": migrated["ciphertext"]})
	do("config", data{"pqc_mode": "required"})
	rejectGroup(t, b, s, "encrypt/old", data{"plaintext": sample})
	if do("decrypt/new", data{"ciphertext": migrated["ciphertext"]})["plaintext"] != sample {
		t.Fatal("migration")
	}
	if do("keys/old/migrate", nil)["fingerprint"] == classic["fingerprint"] {
		t.Fatal("key not replaced")
	}
	rev := do("export/revocation/new", nil)
	rejectGroup(t, b, s, "import/revocation/old", data{"revocation": rev["revocation"]})
	do("import/revocation/new", data{"revocation": rev["revocation"]})
	rejectGroup(t, b, s, "keys/new/enable", nil)
	rejectGroup(t, b, s, "decrypt/new", data{"ciphertext": migrated["ciphertext"]})
	do("keys/new/archive", nil)
	rejectGroup(t, b, s, "keys/new/destroy", data{"expected_fingerprint": "bad"})
	do("keys/new/destroy", data{"expected_fingerprint": current["fingerprint"]})
	k, err := (&request{store: s, ctx: t.Context()}).key("new")
	if err != nil || k.hasSecret() || k.PublicBlob.Size == 0 || k.State != "destroyed" {
		t.Fatal("tombstone")
	}
	rejectGroup(t, b, s, "keys/new", nil)
}

type failingStore struct{ logical.Storage }

func (s failingStore) Put(ctx context.Context, e *logical.StorageEntry) error {
	if e.Key == "keys/demo" {
		return errors.New("test storage failure")
	}
	return s.Storage.Put(ctx, e)
}

func TestAtomicRotation(t *testing.T) {
	b, s := setup(t)
	call(t, b, s, write, "keys/demo", data{"rotation_period": "1d"})
	_, err := b.HandleRequest(t.Context(), &logical.Request{Storage: failingStore{s}, Operation: write, Path: "keys/demo/rotate-primary"})
	if err == nil {
		t.Fatal("storage failure ignored")
	}
	var wg sync.WaitGroup
	results := make(chan bool, 4)
	for i := 0; i < 4; i++ {
		wg.Go(func() {
			res, err := b.HandleRequest(t.Context(), &logical.Request{Storage: s, Operation: write, Path: "keys/demo/rotate", Data: data{"revision": 1}})
			results <- err == nil && res != nil && !res.IsError()
		})
	}
	wg.Wait()
	close(results)
	var count int
	for ok := range results {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("commits %d", count)
	}
	r := &request{store: s, ctx: t.Context()}
	k, err := r.key("demo")
	if err != nil {
		t.Fatal(err)
	}
	if k.Generation != 2 || k.NextRotation <= time.Now().Unix() {
		t.Fatal("bad generation or schedule")
	}
	k.NextRotation = 1
	if err = r.save(k); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = b.(*backend).periodic(t.Context(), &logical.Request{Storage: s}); err != nil {
			t.Fatal(err)
		}
	}
	if call(t, b, s, read, "keys/demo", nil)["generation"] != 3 {
		t.Fatal("periodic rotation not idempotent")
	}
}

func TestPrivateImport(t *testing.T) {
	b, s := setup(t)
	e, err := cert.Generate("pqc-hybrid", "Imported", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cert.Serialize(e, true)
	if err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("disposable test passphrase")
	request := data{"format": "binary", "private_key": base64.StdEncoding.EncodeToString(raw), "passphrase": string(passphrase), "expected_fingerprint": fingerprint(e)}
	rejectGroup(t, b, s, "import/private/demo", request)
	c := &packet.Config{AEADConfig: &packet.AEADConfig{DefaultMode: packet.AEADModeGCM}, S2KConfig: &s2k.Config{S2KMode: s2k.Argon2S2K, Argon2Config: &s2k.Argon2Config{Memory: 1024, NumberOfPasses: 1, DegreeOfParallelism: 1}}}
	if err = e.EncryptPrivateKeys(passphrase, c); err != nil {
		t.Fatal(err)
	}
	raw, err = cert.Serialize(e, true)
	if err != nil {
		t.Fatal(err)
	}
	request["private_key"] = base64.StdEncoding.EncodeToString(raw)
	request["passphrase"] = "incorrect"
	rejectGroup(t, b, s, "import/private/demo", request)
	request["passphrase"] = string(passphrase)
	call(t, b, s, write, "import/private/demo", request)
	stored, err := s.Get(t.Context(), "keys/demo")
	if err != nil || bytes.Contains(stored.Value, passphrase) {
		t.Fatal("passphrase persisted")
	}
	call(t, b, s, write, "sign/demo", data{"input": sample})
}

func TestParts(t *testing.T) {
	b, s := setup(t)
	call(t, b, s, write, "keys/a", nil)
	for _, d := range []data{
		{"plaintext": sample, "plaintext_parts": []any{sample}},
		{"plaintext_parts": []any{sample, 1}},
		{"plaintext_parts": []any{}},
		{"plaintext_parts": []any{""}},
		{"plaintext_parts": []any{string(make([]byte, (1<<20)+1))}},
	} {
		rejectGroup(t, b, s, "encrypt/a", d)
	}
	out := call(t, b, s, write, "encrypt/a", data{"plaintext_parts": []any{sample[:3], sample[3:]}})
	msg := out["ciphertext"].(string)
	result := call(t, b, s, write, "decrypt/a", data{"ciphertext_parts": []any{msg[:10], msg[10:]}})
	if result["plaintext"] != sample {
		t.Fatal("input changed")
	}
}
