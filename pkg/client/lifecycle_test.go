package client

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestLifecycleBindings(t *testing.T) {
	ctx := t.Context()
	c := backendClient(t)
	no := false
	key, err := c.CreateKeyWithOptions(ctx, "sample", KeyOptions{
		RotationPeriod: "20d", SubkeyLifetime: "12d", RenewBefore: "2d", RotateEncryptionSubkeys: &no,
	})
	requireOK(t, err)
	status, err := c.KeyStatus(ctx, key.Name)
	requireOK(t, err)
	if !status.RotationEnabled || status.RotateEncryptionSubkeys || !status.RotateSigningSubkeys || status.SubkeyLifetime != 12*86400 || status.RenewBefore != 2*86400 {
		t.Fatal(status)
	}
	key, err = c.ConfigureRotation(ctx, key.Name, RotationOptions{RotationEnabled: &no}, key.Revision)
	requireOK(t, err)
	if key.RotationEnabled || key.NextRotation != 0 {
		t.Fatal(key)
	}
	sub, err := c.Subkeys(ctx, key.Name)
	requireOK(t, err)
	fp := sub[0].Fingerprint
	key, err = c.ExpireSubkey(ctx, key.Name, fp, "30d", key.Revision)
	requireOK(t, err)
	sub, err = c.Subkeys(ctx, key.Name)
	requireOK(t, err)
	if sub[0].Expires-sub[0].Created != 30*86400 {
		t.Fatal(sub)
	}
	key, err = c.RevokeSubkey(ctx, key.Name, fp, "retired", key.Revision)
	requireOK(t, err)
	sub, err = c.Subkeys(ctx, key.Name)
	requireOK(t, err)
	if !sub[0].Revoked {
		t.Fatal(sub)
	}
	ids, err := c.IdentityStatus(ctx, key.Name)
	requireOK(t, err)
	if len(ids.IDs) != 1 {
		t.Fatal(ids)
	}
	for id, uid := range ids.IDs {
		if uid != "sample" || ids.States[id] != "valid" {
			t.Fatal(ids)
		}
		_, err = c.RevokeIdentityID(ctx, key.Name, id, key.Revision)
		requireOK(t, err)
		updated, err := c.IdentityStatus(ctx, key.Name)
		requireOK(t, err)
		if updated.States[id] != "revoked" {
			t.Fatal(updated)
		}
	}
	if _, err = c.ExpireSubkey(ctx, "sample", strings.Repeat("../", 20), "0", 1); err == nil {
		t.Fatal("invalid path accepted")
	}
}

func TestInventoryPaging(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	for _, name := range []string{"b", "a"} {
		requireOK(t, c.CreateKey(ctx, name, name, "", ""))
	}
	first, err := c.InventoryPage(ctx, 1, "")
	requireOK(t, err)
	if len(first.Keys) != 1 || first.Keys[0].Name != "a" || first.Next != "a" {
		t.Fatal(first)
	}
	last, err := c.InventoryPage(ctx, 1, first.Next)
	requireOK(t, err)
	if len(last.Keys) != 1 || last.Keys[0].Name != "b" || last.Next != "" {
		t.Fatal(last)
	}
	matched, err := c.LookupFingerprint(ctx, first.Keys[0].Fingerprint)
	requireOK(t, err)
	if len(matched) != 1 || matched[0].Name != "a" {
		t.Fatal(matched)
	}
	r, err := c.Rebuild(ctx, 1, "")
	requireOK(t, err)
	if r.Processed != 1 || r.Next != "a" || r.Migrated != 0 {
		t.Fatal(r)
	}
	r, err = c.Rebuild(ctx, 1, r.Next)
	requireOK(t, err)
	if r.Processed != 1 || r.Next != "" {
		t.Fatal(r)
	}
	if _, err = c.Rebuild(ctx, 101, ""); err == nil {
		t.Fatal("oversized rebuild")
	}
	if _, err = c.LookupFingerprint(ctx, "123"); err == nil {
		t.Fatal("short fingerprint")
	}
}

func TestInventoryFollowsNext(t *testing.T) {
	c := mockClient(t, func(w http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		name, next := "one", "one"
		if after == "one" {
			name, next = "two", ""
		}
		requireOK(t, json.NewEncoder(w).Encode(data{"data": data{"keys": []data{{"name": name}}, "next": next}}))
	})
	items, err := c.Inventory(t.Context())
	requireOK(t, err)
	if len(items.Keys) != 2 || items.Keys[1].Name != "two" {
		t.Fatal(items)
	}
}
