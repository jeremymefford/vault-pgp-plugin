package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/jeremymefford/vault-pgp-plugin/internal/backend"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

// Exercise Vault API serialization and plugin routing without a listening
// socket, external Vault service, user credentials or persistent key material.
func backendClient(t *testing.T) *Client {
	t.Helper()
	cfg := logical.TestBackendConfig()
	cfg.StorageView = &logical.InmemStorage{}
	engine, err := backend.Factory(t.Context(), cfg)
	requireOK(t, err)
	return mockClient(t, func(w http.ResponseWriter, r *http.Request) {
		req := &logical.Request{Storage: cfg.StorageView, Operation: logical.ReadOperation, Path: strings.TrimPrefix(r.URL.Path, "/v1/pgp/")}
		if r.Method == http.MethodDelete {
			req.Operation = logical.DeleteOperation
		}
		if q := r.URL.Query(); len(q) > 0 {
			req.Data = data{}
			for key := range q {
				req.Data[key] = q.Get(key)
			}
		}
		if r.Method == http.MethodPut {
			req.Operation = logical.UpdateOperation
			requireOK(t, json.NewDecoder(r.Body).Decode(&req.Data))
		}
		resp, err := engine.HandleRequest(r.Context(), req)
		requireOK(t, err)
		if resp == nil {
			w.WriteHeader(404)
			return
		}
		if resp.IsError() {
			w.WriteHeader(400)
			requireOK(t, json.NewEncoder(w).Encode(data{"errors": []string{resp.Error().Error()}}))
			return
		}
		requireOK(t, json.NewEncoder(w).Encode(data{"data": resp.Data}))
	})
}
func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestKeyOptionsAndTransport(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	k, err := c.CreateKeyWithOptions(ctx, "a", KeyOptions{RealName: "Example", Expiration: "30d", RotationPeriod: "1d", Exportable: true})
	requireOK(t, err)
	if !k.Exportable || !k.PQC || k.Expired || k.Created <= 0 || k.Expires-k.Created != 30*86400 || k.NextRotation <= 0 || k.RotationPeriod != 86400 || k.Type != "managed" || k.Name != "a" {
		t.Fatal(k)
	}
	pass := "disposable transport test"
	protected, err := c.ExportPrivate(ctx, k.Name, k.Fingerprint, pass)
	requireOK(t, err)
	restored, err := c.ImportPrivate(ctx, "b", protected, pass, k.Fingerprint, false)
	requireOK(t, err)
	if restored.State != "active" || restored.Exportable || restored.Type != "imported" {
		t.Fatal(restored)
	}
	if _, err = c.ImportSubkeys(ctx, "c", protected, pass, k.Fingerprint); err == nil {
		t.Fatal("offline import accepted full private key")
	}
	requireOK(t, c.PutKeyring(ctx, "r", Keyring{Signers: []string{"a"}}))
	ring, err := c.ExportKeyring(ctx, "r")
	requireOK(t, err)
	result, err := c.ImportKeyring(ctx, ring)
	requireOK(t, err)
	if result.Created != 1 || len(result.Keys) != 1 || result.Keys[0].State != "pending" || result.Fingerprints[0] != k.Fingerprint {
		t.Fatal(result)
	}
	next, err := c.AddSubkey(ctx, "a", "sign", "7d", k.Revision)
	requireOK(t, err)
	if next.Revision != k.Revision+1 || next.Generation != 2 {
		t.Fatal(next)
	}
	pub, err := c.ExportPublic(ctx, "a")
	requireOK(t, err)
	stage, err := c.UpdatePublic(ctx, k.Fingerprint, pub, result.Keys[0].Revision)
	requireOK(t, err)
	revocation, err := c.ExportRevocation(ctx, "a", "retired")
	requireOK(t, err)
	stage, err = c.ImportRevocation(ctx, k.Fingerprint, revocation, stage.Revision)
	requireOK(t, err)
	if stage.State != "revoked" {
		t.Fatal(stage)
	}
}

func TestSignedMessagesAndBatch(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	key, err := c.CreateKeyWithOptions(ctx, "a", KeyOptions{})
	requireOK(t, err)
	requireOK(t, c.PutKeyring(ctx, "r", Keyring{Signers: []string{"a"}}))
	text := []byte("Test 🐈\n-dash")
	binary := []byte{0, 255, 1, 2}
	embedded, err := c.SignEmbedded(ctx, "a", binary)
	requireOK(t, err)
	cleartext, err := c.SignCleartext(ctx, "a", text)
	requireOK(t, err)
	check := func(v VerifiedMessage, e error, want []byte) {
		t.Helper()
		requireOK(t, e)
		if !v.Valid || v.Signer != key.Fingerprint || !bytes.Equal(v.Plaintext, want) {
			t.Fatal("bad verified message", v)
		}
	}
	v, err := c.VerifyEmbedded(ctx, "a", embedded)
	check(v, err, binary)
	v, err = c.VerifyKeyringEmbedded(ctx, "r", embedded)
	check(v, err, binary)
	v, err = c.VerifyCleartext(ctx, "a", cleartext)
	check(v, err, text)
	v, err = c.VerifyKeyringCleartext(ctx, "r", cleartext)
	check(v, err, text)
	v, err = c.VerifyCleartext(ctx, "a", strings.Replace(cleartext, "Test", "Altered", 1))
	requireOK(t, err)
	if v.Valid || v.Plaintext != nil {
		t.Fatal("invalid message returned content")
	}

	items := [][]byte{text, binary}
	ciphertexts, err := c.BatchEncrypt(ctx, "a", items)
	requireOK(t, err)
	plain, err := c.BatchDecrypt(ctx, "a", ciphertexts)
	requireOK(t, err)
	for i, p := range plain {
		if !bytes.Equal(p, items[i]) {
			t.Fatal("batch plaintext mismatch")
		}
	}
	sigs, err := c.BatchSign(ctx, "a", items)
	requireOK(t, err)
	results, err := c.BatchVerify(ctx, "a", []VerifyInput{{text, sigs[0]}, {text, sigs[1]}})
	requireOK(t, err)
	if !results[0].Valid || results[0].Signer != key.Fingerprint || results[1].Valid {
		t.Fatal(results)
	}
}

func TestUnicodeSplit(t *testing.T) {
	s := strings.Repeat("a", (512<<10)-1) + "🌅" + strings.Repeat("星", 200000)
	for _, name := range []string{"public_key", "message"} {
		body := data{name: s}
		requireOK(t, splitPayload(body))
		pieces := body[name+"_parts"].([]string)
		for _, part := range pieces {
			if !utf8.ValidString(part) || len(part) > 512<<10 {
				t.Fatal("invalid UTF-8 chunk")
			}
		}
		if strings.Join(pieces, "") != s {
			t.Fatal("payload changed")
		}
	}
	if splitPayload(data{"message": "\xff"}) == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func TestMalformedOperations(t *testing.T) {
	c := mockClient(t, func(w http.ResponseWriter, r *http.Request) {
		requireOK(t, json.NewEncoder(w).Encode(data{"data": data{"valid": true, "plaintext": "QQ==", "batch_results": []data{{"plaintext": "QQ=="}, {"plaintext": "!"}}}}))
	})
	ctx := t.Context()
	if v, err := c.VerifyEmbedded(ctx, "a", "input"); err == nil || v.Plaintext != nil {
		t.Fatal("missing signer accepted")
	}
	for _, input := range [][]string{{"one"}, {"one", "two"}, {}, make([]string, 33)} {
		if result, err := c.BatchDecrypt(ctx, "a", input); err == nil || result != nil {
			t.Fatal("returned incomplete batch")
		}
	}
}

func TestSDKOfflineImport(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	pass := "disposable offline test"
	e, err := cert.Generate("gnupg", "Test", "", 0, 0)
	requireOK(t, err)
	requireOK(t, e.EncryptPrivateKeys([]byte(pass), nil))
	var public bytes.Buffer
	requireOK(t, e.PrimaryKey.Serialize(&public))
	primary, err := packet.NewOpaqueReader(&public).Next()
	requireOK(t, err)
	// GnuPG dummy mode 1 carries only the public portion of the primary.
	primary.Tag = 5
	primary.Contents = append(primary.Contents, 255, 0, 101, 0, 'G', 'N', 'U', 1)
	var out strings.Builder
	w, err := armor.Encode(&out, pgp.PrivateKeyType, nil)
	requireOK(t, err)
	requireOK(t, primary.Serialize(w))
	for _, id := range e.Identities {
		requireOK(t, id.Serialize(w))
	}
	for _, sub := range e.Subkeys {
		requireOK(t, sub.Serialize(w, true))
	}
	requireOK(t, w.Close())
	pin := fmt.Sprintf("%X", e.PrimaryKey.Fingerprint)
	key, err := c.ImportSubkeys(ctx, "offline", out.String(), pass, pin)
	requireOK(t, err)
	if key.State != "active" || key.Type != "subkeys-only" || key.Exportable || key.Fingerprint != pin {
		t.Fatal(key)
	}
}

func TestSDKHistory(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	k, err := c.CreateKeyWithOptions(ctx, "archive", KeyOptions{})
	requireOK(t, err)
	sig, err := c.Sign(ctx, "archive", []byte("signed"))
	requireOK(t, err)
	next, err := c.ChangeKey(ctx, "archive", KeyChange{Action: "rotate-primary", Revision: k.Revision})
	requireOK(t, err)
	requireOK(t, c.RetirePrimary(ctx, "archive", 1, k.Fingerprint, next.Revision))
	result, err := c.VerifyHistory(ctx, "archive", 1, k.Fingerprint, []byte("signed"), sig)
	requireOK(t, err)
	if !result.Valid {
		t.Fatal("signature failed after retirement")
	}
}

func TestInventoryAndMembership(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	a, err := c.CreateKeyWithOptions(ctx, "a", KeyOptions{RealName: "Operator"})
	requireOK(t, err)
	requireOK(t, c.CreateKey(ctx, "b", "Bob", "", ""))
	h, err := c.Health(ctx)
	requireOK(t, err)
	caps, err := c.Capabilities(ctx)
	requireOK(t, err)
	inventory, err := c.Inventory(ctx)
	requireOK(t, err)
	if h.PQCMode != "required" || caps.MaxRecipients != 32 || len(inventory.Keys) != 2 {
		t.Fatal("mount info")
	}
	k, err := c.KeyStatus(ctx, "a")
	requireOK(t, err)
	ids, err := c.Identities(ctx, "a")
	requireOK(t, err)
	sub, err := c.Subkeys(ctx, "a")
	requireOK(t, err)
	versions, err := c.Versions(ctx, "a")
	requireOK(t, err)
	if !k.PolicyAllowsProfile || k.RecordBytes <= 0 || k.NearStorageLimit || len(ids) != 1 || len(sub) != 2 || !sub[0].Selected || !versions.PrivateMaterialPresent[a.Fingerprint] {
		t.Fatal("key metadata")
	}
	_, err = c.ExportPublicGeneration(ctx, "a", 1)
	requireOK(t, err)
	requireOK(t, c.PutKeyring(ctx, "team", Keyring{Recipients: []string{"a"}}))
	rev, err := c.PutMember(ctx, "team", "b", []string{"encrypt", "verify"}, 1)
	requireOK(t, err)
	status, err := c.KeyringStatus(ctx, "team")
	requireOK(t, err)
	matches, err := c.SearchKeyring(ctx, "team", "Bob")
	requireOK(t, err)
	if rev != 2 || !status.Current || !status.PQC || len(status.Members) != 2 || len(matches) != 1 || matches[0].Name != "b" {
		t.Fatal("ring info")
	}
	if c.RemoveMember(ctx, "team", "b", 1) == nil {
		t.Fatal("stale revision")
	}
	requireOK(t, c.RemoveMember(ctx, "team", "b", rev))
}
