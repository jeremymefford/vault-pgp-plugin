package backend

import (
	"github.com/hashicorp/vault/sdk/logical"
	"slices"
	"testing"
)

func TestRecoveryOnlyProfiles(t *testing.T) {
	b, s := setup(t)
	put := func(path string, body data) data { return call(t, b, s, write, path, body) }
	get := func(path string) data { return call(t, b, s, read, path, nil) }
	deny := func(path string, body data) { rejectGroup(t, b, s, path, body) }
	const policy = "config/crypto-policy"
	defaults := []string{"gnupg", "legacy-rsa"}
	if !slices.Equal(get(policy)["recovery_only_profiles"].([]string), defaults) {
		t.Fatal("unsafe initial policy")
	}
	put("config", data{"pqc_mode": "permissive"})
	for _, p := range defaults {
		deny("keys/old", data{"profile": p})
	}
	for _, v := range []any{"", "unknown", []any{"legacy-rsa", "legacy-rsa"}, []any{false}} {
		deny(policy, data{"recovery_only_profiles": v})
	}
	put(policy, data{"recovery_only_profiles": "legacy-rsa"})
	deny("keys/rsa", data{"profile": "legacy-rsa"})
	old := put("keys/old", data{"profile": "gnupg", "exportable": true, "rotation_period": "1d"})
	put("keys/new", nil)
	plain := data{"plaintext": sample}
	cipher := data{"ciphertext": put("encrypt/old", plain)["ciphertext"]}
	sig := data{"signature": put("sign/old", data{"input": sample})["signature"], "input": sample}
	put("keyrings/old", data{"recipients": "old", "decryptors": "old", "signers": "old"})
	put("keyrings/new", data{"recipients": "new"})
	put("roles/old", data{"keyring": "old", "signing_key": "old", "decryption_key": "old"})
	put("roles/upgrade", data{"keyring": "new", "decryption_key": "old"})
	signed := put("sign-encrypt/old", plain)
	put(policy, data{"recovery_only_profiles": defaults})
	if get("keys/old")["recovery_only"] != true || get("keys/old/pqc-status")["policy_allows_profile"] != false {
		t.Fatal("missing status")
	}
	for _, path := range []string{"encrypt/old", "encrypt-keyring/old", "sign-encrypt/old"} {
		deny(path, plain)
	}
	for _, path := range []string{"sign/old", "sign-embedded/old", "sign-cleartext/old"} {
		deny(path, data{"input": sample})
	}
	deny("batch/encrypt/old", data{"batch_input": []any{plain}})
	deny("batch/sign/old", data{"batch_input": []any{data{"input": sample}}})
	deny("verify/old", sig)
	deny("verify-keyring/old", sig)
	deny("decrypt-verify/old", data{"ciphertext": signed["ciphertext"]})
	deny("reencrypt/old", cipher)
	deny("keys/old/rotate", nil)
	deny("keys/old/rotate-primary", data{"profile": "gnupg"})
	deny("keys/old/subkeys", data{"usage": "encrypt"})
	deny("keys/old/config", data{"rotation_enabled": true})
	deny("keys/old/expire", data{"expiration": "1d"})
	deny("keys/old/identities", data{"name_real": "New"})
	r := request{ctx: t.Context(), store: s}
	k, err := r.key("old")
	if err != nil {
		t.Fatal(err)
	}
	k.NextRotation = 1
	if err = r.save(k); err != nil {
		t.Fatal(err)
	}
	if err = b.(*backend).periodic(t.Context(), &logical.Request{Storage: s}); err != nil {
		t.Fatal(err)
	}
	if get("keys/old")["generation"] != 1 {
		t.Fatal("automatic rotation created a restricted key")
	}
	for _, path := range []string{"decrypt/old", "decrypt-keyring/old"} {
		if put(path, cipher)["plaintext"] != sample {
			t.Fatal("recovery decryption failed")
		}
	}
	put("batch/decrypt/old", data{"batch_input": []any{cipher}})
	upgraded := put("reencrypt/upgrade", cipher)
	if put("decrypt/new", data{"ciphertext": upgraded["ciphertext"]})["plaintext"] != sample {
		t.Fatal("migration failed")
	}
	get("export/public/old")
	put("export/private/old", data{"expected_fingerprint": old["fingerprint"], "passphrase": "disposable export test only"})
	put(policy, data{"allow_legacy_decryption": false})
	deny("decrypt/old", cipher)
	put(policy, data{"allow_legacy_decryption": true})
	put("keys/old/migrate", nil)
	history := data{"generation": 1, "expected_fingerprint": old["fingerprint"], "ciphertext": cipher["ciphertext"]}
	if put("recover/old", history)["plaintext"] != sample {
		t.Fatal("historical recovery failed")
	}
	sig["generation"], sig["expected_fingerprint"] = 1, old["fingerprint"]
	deny("verify-history/old", sig)
	put("config", data{"pqc_mode": "required"})
	deny("recover/old", history)
	put(policy, data{"recovery_only_profiles": []any{"pqc-hybrid", "gnupg", "legacy-rsa"}})
	deny("keys/blocked", nil)
	deny("encrypt/new", plain)
	put("keys/high", data{"profile": "pqc-high"})
	put("encrypt/high", plain)
}
