package client

import (
	"bytes"
	"testing"
)

func TestPolicyAndPassword(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	pass := "disposable phrase for lifecycle"
	msg := []byte{0, 128, 255}
	if _, err := c.EncryptPassphrase(ctx, msg, pass); err == nil {
		t.Fatal("enabled by default")
	}
	p, err := c.CryptoPolicy(ctx)
	requireOK(t, err)
	p.PQCMode = "preferred"
	p.AllowPassphrase = true
	_, err = c.SetCryptoPolicy(ctx, p)
	requireOK(t, err)
	if _, err = c.SetCryptoPolicy(ctx, p); err == nil {
		t.Fatal("stale update")
	}
	ct, err := c.EncryptPassphrase(ctx, msg, pass)
	requireOK(t, err)
	plain, err := c.DecryptPassphrase(ctx, ct, pass)
	requireOK(t, err)
	if !bytes.Equal(plain, msg) {
		t.Fatal("plaintext changed")
	}
	if plain, err = c.DecryptPassphrase(ctx, ct, pass+"x"); err == nil || plain != nil {
		t.Fatal("wrong password accepted")
	}
	requireOK(t, c.CreateKey(ctx, "one", "One", "", ""))
	requireOK(t, c.PutKeyring(ctx, "source", Keyring{Recipients: []string{"one"}, DefaultSigner: "one"}))
	requireOK(t, c.PutRole(ctx, "demo", Role{Keyring: "source", UseDefaultSigner: true}))
	arm, err := c.ExportKeyring(ctx, "source")
	requireOK(t, err)
	staged, err := c.StageKeyring(ctx, "dest", arm, 0)
	requireOK(t, err)
	history, err := c.MembershipChanges(ctx, "dest")
	requireOK(t, err)
	if staged.Revision != 1 || len(history) != 1 || len(history[0].Recipients) != 0 {
		t.Fatal("staging approved membership")
	}
}

func TestRecoveryOnlyPolicy(t *testing.T) {
	c := backendClient(t)
	ctx := t.Context()
	p, err := c.CryptoPolicy(ctx)
	requireOK(t, err)
	if len(p.RecoveryOnlyProfiles) != 2 {
		t.Fatal("missing recovery defaults")
	}
	p.RecoveryOnlyProfiles = []string{}
	next, err := c.SetCryptoPolicy(ctx, p)
	requireOK(t, err)
	if next.RecoveryOnlyProfiles == nil || len(next.RecoveryOnlyProfiles) != 0 {
		t.Fatal("explicit empty list lost")
	}
	next.RecoveryOnlyProfiles = nil
	if _, err = c.SetCryptoPolicy(ctx, next); err == nil {
		t.Fatal("nil cleared policy")
	}
}
