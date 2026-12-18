package backend

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

type interruptedBundle struct {
	logical.Storage
	fail string
}

func (s interruptedBundle) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if entry.Key == s.fail {
		return errors.New("staging interrupted")
	}
	return s.Storage.Put(ctx, entry)
}

func TestStageBundle(t *testing.T) {
	src, origin := setup(t)
	for _, name := range []string{"a", "b"} {
		call(t, src, origin, write, "keys/"+name, nil)
	}
	call(t, src, origin, write, "keys/a/identities", data{"name_real": "Additional"})
	call(t, src, origin, write, "keyrings/senders", data{"signers": "a,b"})
	exported := call(t, src, origin, read, "keyrings/senders/export", nil)
	names := exported["fingerprints"].([]string)
	raw := exported["public_key"].(string)
	in := data{"public_key_parts": []any{raw[:20], raw[20:]}}
	b, s := setup(t)
	path := "import/keyring"
	rejectGroup(t, b, s, path, data{"public_key": raw, "public_key_parts": in["public_key_parts"]})
	rejectGroup(t, b, s, path, data{"public_key": raw, "expected_fingerprint": names[0]})
	_, err := b.HandleRequest(t.Context(), &logical.Request{Path: path, Operation: write, Storage: interruptedBundle{s, "keys/" + names[1]}, Data: in})
	if err == nil {
		t.Fatal("ignored storage error")
	}
	stored, err := s.List(t.Context(), "keys/")
	if err != nil || !slices.Equal(stored, names[:1]) {
		t.Fatal("wrong partial state", stored, err)
	}
	out := call(t, b, s, write, path, in)
	if out["created"] != 1 || out["unchanged"] != 1 || !slices.Equal(out["fingerprints"].([]string), names) {
		t.Fatal(out)
	}
	for _, m := range out["keys"].([]data) {
		if m["name"] != m["fingerprint"] || m["state"] != "pending" || m["type"] != "public" || m["revision"] != 1 {
			t.Fatal(m)
		}
	}
	if n := call(t, b, s, write, path, data{"public_key": raw})["created"]; n != 0 {
		t.Fatal("retry changed records")
	}
	if rings, err := s.List(t.Context(), "keyrings/"); err != nil || len(rings) != 0 {
		t.Fatal("keyring created")
	}
	rejectGroup(t, b, s, "keyrings/unauthorized", data{"signers": names[0]})
	call(t, b, s, write, "keys/"+names[0]+"/approve", data{"expected_fingerprint": names[0]})
	rejectGroup(t, b, s, path, in)
}

func TestBundlePreflight(t *testing.T) {
	b, s := setup(t)
	generate := func(name string, revoked bool) (string, []byte) {
		e, err := cert.Generate("gnupg", name, "", 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if revoked {
			if err = cert.Revoke(e, "", "retired"); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := cert.Serialize(e, false)
		if err != nil {
			t.Fatal(err)
		}
		return fingerprint(e), raw
	}
	first, a := generate("first", true)
	last, z := generate("last", false)
	input := func(raw []byte) data {
		return data{"format": "binary", "public_key": base64.StdEncoding.EncodeToString(raw)}
	}
	path := "import/keyring"
	call(t, b, s, write, "keys/"+last, nil)
	rejectGroup(t, b, s, path, input(append(a, z...)))
	rejectGroup(t, b, s, path, input(append(a, z[:len(z)-2]...)))
	if rec, err := s.Get(t.Context(), "keys/"+first); rec != nil || err != nil {
		t.Fatal("preflight wrote partial record")
	}
	out := call(t, b, s, write, path, input(a))
	if out["keys"].([]data)[0]["state"] != "revoked" {
		t.Fatal("lost revocation")
	}
	if call(t, b, s, write, path, input(a))["unchanged"] != 1 {
		t.Fatal("failed revoked replay")
	}
}
