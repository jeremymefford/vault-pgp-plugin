package client

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

// KeyOptions uses Vault duration strings for expiration and rotation.
// Exportable is a creation-time opt-in to protected private key export.
type KeyOptions struct {
	RealName, Email, Profile                                       string
	Bits                                                           int
	Expiration, RotationPeriod                                     string
	Exportable                                                     bool
	SubkeyLifetime, RenewBefore                                    string
	RotationEnabled, RotateSigningSubkeys, RotateEncryptionSubkeys *bool
}

func (c *Client) CreateKeyWithOptions(ctx context.Context, name string, o KeyOptions) (Key, error) {
	body := data{"name_real": o.RealName, "email": o.Email, "exportable": o.Exportable}
	if o.Profile != "" {
		body["profile"] = o.Profile
	}
	if o.Bits != 0 {
		body["bits"] = o.Bits
	}
	if o.Expiration != "" {
		body["expiration"] = o.Expiration
	}
	schedule := RotationOptions{RotationPeriod: o.RotationPeriod, SubkeyLifetime: o.SubkeyLifetime, RenewBefore: o.RenewBefore,
		RotationEnabled: o.RotationEnabled, RotateSigningSubkeys: o.RotateSigningSubkeys, RotateEncryptionSubkeys: o.RotateEncryptionSubkeys}
	schedule.apply(body)
	return decode[Key](c.request(ctx, "keys", name, body))
}

// AddSubkey adds a single "sign" or "encrypt" subkey to the current revision.
func (c *Client) AddSubkey(ctx context.Context, name, usage, expiration string, revision int) (Key, error) {
	if !resource.MatchString(name) || revision < 1 || (usage != "sign" && usage != "encrypt") {
		return Key{}, errors.New("valid name, usage and revision required")
	}
	body := data{"usage": usage, "revision": revision}
	if expiration != "" {
		body["expiration"] = expiration
	}
	return decode[Key](c.call(ctx, "keys/"+name+"/subkeys", body))
}

// ImportPrivate accepts a protected armored certificate. An empty expected
// fingerprint leaves an unrevoked key pending independent approval.
func (c *Client) ImportPrivate(ctx context.Context, name, armored, passphrase, expectedFingerprint string, exportable bool) (Key, error) {
	return c.importSecret(ctx, "import/private", name, armored, passphrase, expectedFingerprint, data{"exportable": exportable})
}

// ImportSubkeys imports a GnuPG export with an offline primary key.
func (c *Client) ImportSubkeys(ctx context.Context, name, armored, passphrase, expectedFingerprint string) (Key, error) {
	return c.importSecret(ctx, "import/subkeys", name, armored, passphrase, expectedFingerprint, data{})
}

func (c *Client) importSecret(ctx context.Context, route, name, armored, passphrase, pin string, body data) (Key, error) {
	if passphrase == "" || len(passphrase) > 4096 || !utf8.ValidString(passphrase) || !utf8.ValidString(armored) {
		return Key{}, errors.New("invalid private key input or passphrase")
	}
	body["private_key"], body["passphrase"] = armored, passphrase
	if pin != "" {
		body["expected_fingerprint"] = pin
	}
	return decode[Key](c.request(ctx, route, name, body))
}

// ExportPrivate requires an exportable key and returns protected ASCII armor.
func (c *Client) ExportPrivate(ctx context.Context, name, expectedFingerprint, passphrase string) (string, error) {
	if expectedFingerprint == "" || len(passphrase) < 16 || len(passphrase) > 4096 || !utf8.ValidString(passphrase) {
		return "", errors.New("expected fingerprint and a 16 to 4096 byte UTF-8 passphrase required")
	}
	d, err := c.request(ctx, "export/private", name, data{"expected_fingerprint": expectedFingerprint, "passphrase": passphrase})
	if err != nil {
		return "", err
	}
	fp, _ := d["fingerprint"].(string)
	armor, _ := d["private_key"].(string)
	if !strings.EqualFold(fp, expectedFingerprint) || cert.CheckProtectedExport(armor, expectedFingerprint) != nil {
		return "", errors.New("unexpected private key export response")
	}
	return armor, nil
}

type KeyringImport struct {
	Revision     int      `json:"revision"`
	Fingerprints []string `json:"fingerprints"`
	Keys         []Key    `json:"keys"`
	Created      int      `json:"created"`
	Unchanged    int      `json:"unchanged"`
}

// ImportKeyring stages public certificates by fingerprint, without approving
// them or creating a keyring. Retry the same armor after an interrupted write.
func (c *Client) ImportKeyring(ctx context.Context, armored string) (KeyringImport, error) {
	return decode[KeyringImport](c.call(ctx, "import/keyring", data{"public_key": armored}))
}

func (c *Client) ExportKeyring(ctx context.Context, name string) (string, error) {
	if !resource.MatchString(name) {
		return "", errors.New("invalid keyring name")
	}
	d, err := c.call(ctx, "keyrings/"+name+"/export", nil)
	if err != nil {
		return "", err
	}
	value, ok := d["public_key"].(string)
	if !ok || value == "" {
		return "", errors.New("missing public keyring")
	}
	return value, nil
}

func (c *Client) UpdatePublic(ctx context.Context, name, armored string, revision int) (Key, error) {
	if revision < 1 {
		return Key{}, errors.New("current revision required")
	}
	return decode[Key](c.request(ctx, "import/update", name, data{"public_key": armored, "revision": revision}))
}

func (c *Client) ExportRevocation(ctx context.Context, name, reason string) (string, error) {
	return c.field(ctx, "export/revocation", name, data{"reason": reason}, "revocation")
}

func (c *Client) ImportRevocation(ctx context.Context, name, revocation string, revision int) (Key, error) {
	if revision < 1 {
		return Key{}, errors.New("current revision required")
	}
	return decode[Key](c.request(ctx, "import/revocation", name, data{"revocation": revocation, "revision": revision}))
}

// RefreshSubkeys replaces a GnuPG offline key's complete protected subkey
// set, retaining earlier keys and revocations under the same pinned primary.
func (c *Client) RefreshSubkeys(ctx context.Context, name, armored, passphrase, expectedFingerprint string, revision int) (Key, error) {
	if revision < 1 || expectedFingerprint == "" {
		return Key{}, errors.New("expected fingerprint and revision required")
	}
	return c.importSecret(ctx, "import/refresh-subkeys", name, armored, passphrase, expectedFingerprint, data{"revision": revision})
}
