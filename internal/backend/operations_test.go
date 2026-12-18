package backend

import (
	"testing"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

func TestExportPolicy(t *testing.T) {
	b, s := setup(t)
	const pass = "disposable export phrase for local test"
	for _, name := range []string{"locked", "allowed"} {
		k := call(t, b, s, write, "keys/"+name, data{"exportable": name == "allowed"})
		params := data{"passphrase": pass, "expected_fingerprint": k["fingerprint"]}
		rejectGroup(t, b, s, "keys/"+name+"/config", data{"exportable": true})
		if name == "locked" {
			rejectGroup(t, b, s, "export/private/"+name, params)
			continue
		}
		rejectGroup(t, b, s, "export/private/allowed", data{"passphrase": pass, "expected_fingerprint": "bad"})
		rejectGroup(t, b, s, "export/private/allowed", data{"passphrase": "short", "expected_fingerprint": k["fingerprint"]})
		exported := call(t, b, s, write, "export/private/allowed", params)
		if err := cert.CheckProtectedExport(exported["private_key"].(string), k["fingerprint"].(string)); err != nil {
			t.Fatal(err)
		}
		restored := call(t, b, s, write, "import/private/copy", data{"private_key": exported["private_key"], "passphrase": pass, "expected_fingerprint": k["fingerprint"]})
		if restored["exportable"] != false || restored["state"] != "active" {
			t.Fatal("unexpected restore permissions")
		}
		ct := call(t, b, s, write, "encrypt/allowed", data{"plaintext": "YWJj"})
		if call(t, b, s, write, "decrypt/copy", data{"ciphertext": ct["ciphertext"]})["plaintext"] != "YWJj" {
			t.Fatal("restore error")
		}
		rejectGroup(t, b, s, "export/private/copy", params)
		call(t, b, s, write, "keys/allowed/disable", nil)
		rejectGroup(t, b, s, "export/private/allowed", params)
		call(t, b, s, write, "keys/allowed/enable", nil)
		next := call(t, b, s, write, "keys/allowed/rotate-primary", nil)
		if next["exportable"] != false {
			t.Fatal("new identity inherited export permissions")
		}
	}
}
func TestSubkeyAndStrength(t *testing.T) {
	b, s := setup(t)
	k := call(t, b, s, write, "keys/high", data{"profile": "pqc-high", "rotation_period": "48h"})
	rejectGroup(t, b, s, "keys/high/subkeys", data{"usage": "encrypt,sign"})
	rejectGroup(t, b, s, "keys/high/subkeys", data{"usage": "sign", "revision": 0})
	for i, u := range []string{"sign", "encrypt"} {
		updated := call(t, b, s, write, "keys/high/subkeys", data{"usage": u, "expiration": "72h", "revision": i + 1})
		if updated["generation"] != i+2 || updated["next_rotation"] != k["next_rotation"] {
			t.Fatal("incorrect schedule or generation")
		}
		subs := call(t, b, s, read, "keys/high/subkeys", nil)["subkeys"].([]data)
		if len(subs) != 3+i || subs[i+2][u] != true || subs[i+2]["selected"] != true {
			t.Fatal("incorrect subkey")
		}
	}
	rejectGroup(t, b, s, "keys/high/rotate-primary", data{"profile": "pqc-hybrid"})
	if call(t, b, s, write, "keys/high/rotate-primary", nil)["profile"] != "pqc-high" {
		t.Fatal("silent downgrade")
	}
}
func TestSignedMessages(t *testing.T) {
	b, s := setup(t)
	a := call(t, b, s, write, "keys/a", nil)
	call(t, b, s, write, "keys/b", nil)
	call(t, b, s, write, "keyrings/team", data{"signers": "b,a"})
	for _, kind := range []string{"embedded", "cleartext"} {
		input := "YWJjCg=="
		msg := call(t, b, s, write, "sign-"+kind+"/a", data{"input": input})["message"].(string)
		for _, path := range []string{"verify-" + kind + "/a", "verify-keyring-" + kind + "/team"} {
			res := call(t, b, s, write, path, data{"message_parts": []any{msg[:10], msg[10:]}})
			if res["valid"] != true || res["signer"] != a["fingerprint"] || res["plaintext"] != input {
				t.Fatal("verification failed")
			}
		}
		res := call(t, b, s, write, "verify-"+kind+"/b", data{"message": msg})
		if res["valid"] != false || res["plaintext"] != nil {
			t.Fatal("unverified release")
		}
	}
}
func TestBatches(t *testing.T) {
	b, s := setup(t)
	call(t, b, s, write, "keys/a", nil)
	run := func(op string, in []any) []data {
		return call(t, b, s, write, "batch/"+op+"/a", data{"batch_input": in, "format": "binary"})["batch_results"].([]data)
	}
	ct := run("encrypt", []any{data{"plaintext": "YQ=="}, data{"plaintext": "Yg=="}})
	pt := run("decrypt", []any{ct[1], ct[0]})
	if pt[0]["plaintext"] != "Yg==" || pt[1]["plaintext"] != "YQ==" {
		t.Fatal("wrong order")
	}
	sig := run("sign", []any{data{"input": "YQ=="}})[0]["signature"]
	result := run("verify", []any{data{"input": "YQ==", "signature": sig}, data{"input": "Yg==", "signature": sig}})
	if result[0]["valid"] != true || result[1]["valid"] != false {
		t.Fatal("verification results")
	}
	for _, bad := range []any{[]any{}, make([]any, 33), []any{ct[0], data{"ciphertext": "bad"}}, []any{data{"ciphertext": ct[0]["ciphertext"], "name": "other"}}} {
		rejectGroup(t, b, s, "batch/decrypt/a", data{"batch_input": bad, "format": "binary"})
	}
}

func TestRetirePrimary(t *testing.T) {
	b, s := setup(t)
	k := call(t, b, s, write, "keys/demo", nil)
	sig := call(t, b, s, write, "sign/demo", data{"input": sample})
	signed := data{"input": sample, "signature": sig["signature"], "generation": 1, "expected_fingerprint": k["fingerprint"]}
	ct := call(t, b, s, write, "encrypt/demo", data{"plaintext": sample})
	encrypted := data{"ciphertext": ct["ciphertext"], "generation": 1, "expected_fingerprint": k["fingerprint"]}
	call(t, b, s, write, "keys/demo/rotate", nil)
	call(t, b, s, write, "keys/demo/rotate-primary", nil)
	if call(t, b, s, write, "recover/demo", encrypted)["plaintext"] != sample {
		t.Fatal("recovery before retirement")
	}
	retire := data{"generation": 2, "revision": 2, "expected_fingerprint": k["fingerprint"]}
	rejectGroup(t, b, s, "keys/demo/retire-primary", retire)
	retire["revision"] = 3
	call(t, b, s, write, "keys/demo/retire-primary", retire)
	call(t, b, s, write, "keys/demo/retire-primary", retire)
	rejectGroup(t, b, s, "recover/demo", encrypted)
	if call(t, b, s, write, "verify-history/demo", signed)["valid"] != true {
		t.Fatal("public history lost")
	}
	if call(t, b, s, read, "keys/demo/versions", nil)["private_material_present"].(map[string]bool)[k["fingerprint"].(string)] {
		t.Fatal("retired secret present")
	}
	live := call(t, b, s, read, "keys/demo", nil)
	rejectGroup(t, b, s, "keys/demo/retire-primary", data{"revision": 3, "generation": 3, "expected_fingerprint": live["fingerprint"]})
	call(t, b, s, write, "sign/demo", data{"input": sample})
}
