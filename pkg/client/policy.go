package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"unicode/utf8"
)

type CryptoPolicy struct {
	RecoveryOnlyProfiles   []string `json:"recovery_only_profiles"`
	Revision               int      `json:"revision"`
	PQCMode                string   `json:"pqc_mode"`
	DefaultProfile         string   `json:"default_profile"`
	AllowLegacyEncryption  bool     `json:"allow_legacy_encryption"`
	AllowLegacyDecryption  bool     `json:"allow_legacy_decryption"`
	RequirePQCSignatures   bool     `json:"require_pqc_signatures"`
	AllowPassphrase        bool     `json:"allow_passphrase"`
	MinimumSymmetricCipher string   `json:"minimum_symmetric_cipher"`
	MaxPlaintextBytes      int      `json:"max_plaintext_bytes"`
	MaxMessageBytes        int      `json:"max_message_bytes"`
	MaxCertificateBytes    int      `json:"max_certificate_bytes"`
	MaxRecipients          int      `json:"max_recipients"`
	MaxBulkCertificates    int      `json:"max_bulk_certificates"`
}

func (c *Client) CryptoPolicy(ctx context.Context) (CryptoPolicy, error) {
	return decode[CryptoPolicy](c.call(ctx, "config/crypto-policy", nil))
}

// SetCryptoPolicy sends the complete policy. Start from CryptoPolicy and
// preserve its revision so concurrent changes cause a conflict.
func (c *Client) SetCryptoPolicy(ctx context.Context, p CryptoPolicy) (CryptoPolicy, error) {
	if p.RecoveryOnlyProfiles == nil {
		return CryptoPolicy{}, errors.New("read the current recovery-only profiles before editing policy")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return CryptoPolicy{}, err
	}
	var body data
	if err = json.Unmarshal(raw, &body); err != nil {
		return CryptoPolicy{}, err
	}
	return decode[CryptoPolicy](c.call(ctx, "config/crypto-policy", body))
}
func (c *Client) StageKeyring(ctx context.Context, name, armored string, revision int) (KeyringImport, error) {
	return decode[KeyringImport](c.resourceOperation(ctx, "keyrings", name, "import", data{"public_key": armored, "revision": revision}))
}

type MembershipChange struct {
	Revision   int      `json:"revision"`
	At         int64    `json:"at"`
	Action     string   `json:"action"`
	Recipients []string `json:"recipient_fingerprints"`
}

func (c *Client) MembershipChanges(ctx context.Context, name string) ([]MembershipChange, error) {
	d, err := decode[struct{ Changes []MembershipChange }](c.resourceOperation(ctx, "keyrings", name, "changes", nil))
	return d.Changes, err
}
func (c *Client) EncryptPassphrase(ctx context.Context, input []byte, passphrase string) (string, error) {
	if len(passphrase) < 16 || len(passphrase) > 4096 || !utf8.ValidString(passphrase) {
		return "", errors.New("invalid passphrase")
	}
	d, err := c.call(ctx, "passphrase/encrypt", data{"plaintext": base64.StdEncoding.EncodeToString(input), "passphrase": passphrase})
	if err != nil {
		return "", err
	}
	out, ok := d["ciphertext"].(string)
	if !ok || out == "" {
		return "", errors.New("missing ciphertext")
	}
	return out, nil
}
func (c *Client) DecryptPassphrase(ctx context.Context, ciphertext, passphrase string) ([]byte, error) {
	if len(passphrase) < 16 || len(passphrase) > 4096 || !utf8.ValidString(passphrase) {
		return nil, errors.New("invalid passphrase")
	}
	d, err := c.call(ctx, "passphrase/decrypt", data{"ciphertext": ciphertext, "passphrase": passphrase})
	if err != nil {
		return nil, err
	}
	return plaintext(d)
}
