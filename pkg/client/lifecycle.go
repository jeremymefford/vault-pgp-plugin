package client

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
)

// RotationOptions is a partial update. Omit unchanged durations or pass
// "0" to clear them. Nil switches retain the previous setting.
type RotationOptions struct {
	RotationPeriod, SubkeyLifetime, RenewBefore                    string
	RotationEnabled, RotateSigningSubkeys, RotateEncryptionSubkeys *bool
}

func (o RotationOptions) apply(body data) {
	for k, d := range map[string]string{"rotation_period": o.RotationPeriod, "subkey_lifetime": o.SubkeyLifetime, "renew_before": o.RenewBefore} {
		if d != "" {
			body[k] = d
		}
	}
	for k, b := range map[string]*bool{"rotation_enabled": o.RotationEnabled, "rotate_signing_subkeys": o.RotateSigningSubkeys, "rotate_encryption_subkeys": o.RotateEncryptionSubkeys} {
		if b != nil {
			body[k] = *b
		}
	}
}

func (c *Client) ConfigureRotation(ctx context.Context, name string, options RotationOptions, revision int) (Key, error) {
	body := data{}
	options.apply(body)
	if revision < 1 || len(body) == 0 {
		return Key{}, errors.New("rotation settings and current revision required")
	}
	body["revision"] = revision
	return decode[Key](c.resourceOperation(ctx, "keys", name, "config", body))
}

func validFingerprint(fp string) bool {
	if len(fp) != 40 && len(fp) != 64 {
		return false
	}
	_, err := hex.DecodeString(fp)
	return err == nil
}

// ExpireSubkey sets a lifetime from subkey creation. Use "0" to remove it.
func (c *Client) ExpireSubkey(ctx context.Context, name, fingerprint, expiration string, revision int) (Key, error) {
	if !validFingerprint(fingerprint) || expiration == "" || revision < 1 {
		return Key{}, errors.New("full subkey fingerprint, expiration and current revision required")
	}
	return decode[Key](c.resourceOperation(ctx, "keys", name, "subkeys/"+fingerprint+"/expire", data{"expiration": expiration, "revision": revision}))
}

func (c *Client) RevokeSubkey(ctx context.Context, name, fingerprint, reason string, revision int) (Key, error) {
	if !validFingerprint(fingerprint) || revision < 1 {
		return Key{}, errors.New("full subkey fingerprint and current revision required")
	}
	return decode[Key](c.resourceOperation(ctx, "keys", name, "subkeys/"+fingerprint+"/revoke", data{"reason": reason, "revision": revision}))
}

// IdentityStatus maps SHA-256 user ID digests to raw identities and states.
type IdentityStatus struct {
	Identities []string          `json:"identities"`
	IDs        map[string]string `json:"ids"`
	States     map[string]string `json:"states"`
}

func (c *Client) IdentityStatus(ctx context.Context, name string) (IdentityStatus, error) {
	return decode[IdentityStatus](c.resourceOperation(ctx, "keys", name, "identities", nil))
}

func (c *Client) RevokeIdentityID(ctx context.Context, name, id string, revision int) (Key, error) {
	if len(id) != 64 || !validFingerprint(id) || revision < 1 {
		return Key{}, errors.New("SHA-256 identity ID and current revision required")
	}
	return decode[Key](c.resourceOperation(ctx, "keys", name, "identities/"+id+"/revoke", data{"revision": revision}))
}

type InventoryPage struct {
	Inventory
	Next string `json:"next"`
}

func (c *Client) InventoryPage(ctx context.Context, limit int, after string) (InventoryPage, error) {
	if limit < 1 || limit > 1000 || after != "" && !resource.MatchString(after) {
		return InventoryPage{}, errors.New("inventory needs a limit of 1 to 1000 and an optional key name cursor")
	}
	query := map[string][]string{"limit": {strconv.Itoa(limit)}}
	if after != "" {
		query["after"] = []string{after}
	}
	s, err := c.logical.ReadWithDataWithContext(ctx, c.mount+"inventory", query)
	if err != nil {
		return InventoryPage{}, err
	}
	if s == nil {
		return InventoryPage{}, errors.New("empty inventory response")
	}
	page, err := decode[InventoryPage](s.Data, nil)
	if page.Next != "" && (!resource.MatchString(page.Next) || page.Next <= after) {
		return InventoryPage{}, errors.New("invalid inventory cursor")
	}
	return page, err
}

// LookupFingerprint returns the current records for a full primary fingerprint.
func (c *Client) LookupFingerprint(ctx context.Context, fingerprint string) ([]Key, error) {
	if !validFingerprint(fingerprint) {
		return nil, errors.New("full fingerprint required")
	}
	out, err := decode[struct {
		Matches []Key `json:"matches"`
	}](c.request(ctx, "fingerprints", fingerprint, nil))
	return out.Matches, err
}

type RebuildResult struct {
	Processed int    `json:"processed"`
	Migrated  int    `json:"migrated"`
	Next      string `json:"next"`
	Schema    int    `json:"schema"`
}

// Rebuild processes a single maintenance page. Pass Next as after on the
// following call and stop when Next is empty.
func (c *Client) Rebuild(ctx context.Context, limit int, after string) (RebuildResult, error) {
	if limit < 1 || limit > 100 || after != "" && !resource.MatchString(after) {
		return RebuildResult{}, errors.New("rebuild needs a limit of 1 to 100 and an optional key name cursor")
	}
	body := data{"limit": limit}
	if after != "" {
		body["after"] = after
	}
	return decode[RebuildResult](c.call(ctx, "maintenance/rebuild", body))
}
