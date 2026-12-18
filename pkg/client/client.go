// Package client provides a typed client for a Vault OpenPGP mount.
package client

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/vault/api"
)

// Client uses the caller's Vault authentication, namespace, TLS and retry settings.
type Client struct {
	logical *api.Logical
	mount   string
}

var segment = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)

// New accepts a mount path relative to the Vault namespace, e.g. "pgp".
func New(v *api.Client, mount string) (*Client, error) {
	if v == nil {
		return nil, errors.New("nil Vault client")
	}
	mount = strings.TrimSuffix(mount, "/")
	for _, part := range strings.Split(mount, "/") {
		if !segment.MatchString(part) {
			return nil, errors.New("invalid mount path")
		}
	}
	return &Client{v.Logical(), mount + "/"}, nil
}

var resource = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

type Key struct {
	RecoveryOnly            bool   `json:"recovery_only"`
	PolicyRevision          int    `json:"policy_revision"`
	Name                    string `json:"name"`
	Type                    string `json:"type"`
	Created                 int64  `json:"created"`
	Expires                 int64  `json:"expires"`
	Expired                 bool   `json:"expired"`
	RotationPeriod          int64  `json:"rotation_period"`
	NextRotation            int64  `json:"next_rotation"`
	SubkeyLifetime          int64  `json:"subkey_lifetime"`
	RenewBefore             int64  `json:"renew_before"`
	RotationEnabled         bool   `json:"rotation_enabled"`
	RotateSigningSubkeys    bool   `json:"rotate_signing_subkeys"`
	RotateEncryptionSubkeys bool   `json:"rotate_encryption_subkeys"`
	Exportable              bool   `json:"exportable"`
	PQC                     bool   `json:"pqc"`
	Fingerprint             string `json:"fingerprint"`
	Profile                 string `json:"profile"`
	Generation              int    `json:"generation"`
	State                   string `json:"state"`
	Revision                int    `json:"revision"`
}

type Keyring struct {
	DefaultSigner            string            `json:"default_signer"`
	DefaultSignerFingerprint string            `json:"default_signer_fingerprint"`
	Staged                   []string          `json:"staged"`
	Recipients               []string          `json:"recipients"`
	Signers                  []string          `json:"signers"`
	Decryptors               []string          `json:"decryptors"`
	Fingerprints             map[string]string `json:"fingerprints"`
	Revision                 int               `json:"revision"`
}

type Role struct {
	UseDefaultSigner       bool   `json:"use_default_signer"`
	MinimumValidSignatures int    `json:"minimum_valid_signatures"`
	SigningKey             string `json:"signing_key"`
	DecryptionKey          string `json:"decryption_key"`
	Keyring                string `json:"keyring"`
	SigningFingerprint     string `json:"signing_fingerprint"`
	DecryptionFingerprint  string `json:"decryption_fingerprint"`
	Revision               int    `json:"revision"`
}

type Verification struct {
	Valid  bool   `json:"valid"`
	Signer string `json:"signer"`
}

type data = map[string]any

func (c *Client) request(ctx context.Context, endpoint, name string, body data) (data, error) {
	if !resource.MatchString(name) {
		return nil, errors.New("invalid OpenPGP resource name")
	}
	return c.call(ctx, endpoint+"/"+name, body)
}

// call accepts only internal paths constructed with validated segments.
func (c *Client) call(ctx context.Context, route string, body data) (data, error) {
	path := c.mount + route
	var s *api.Secret
	var err error
	if body == nil {
		s, err = c.logical.ReadWithContext(ctx, path)
	} else {
		if err := splitPayload(body); err != nil {
			return nil, err
		}
		s, err = c.logical.WriteWithContext(ctx, path, body)
	}
	if err != nil {
		return nil, err
	}
	if s == nil {
		if body == nil {
			return nil, errors.New("OpenPGP resource not found")
		}
		return nil, nil
	}
	return s.Data, nil
}

// Keep each transport string below the Vault 2.x JSON string limit.
// All parts travel in one request and form one OpenPGP message.
func splitPayload(body data) error {
	const partSize = 512 << 10
	for _, key := range []string{"input", "plaintext", "ciphertext", "signature", "public_key", "message"} {
		value, ok := body[key].(string)
		if ok && !utf8.ValidString(value) {
			return errors.New("invalid UTF-8 payload")
		}
		if !ok || len(value) <= partSize {
			continue
		}
		var parts []string
		for len(value) > partSize {
			end := partSize
			for !utf8.RuneStart(value[end]) {
				end--
			}
			parts = append(parts, value[:end])
			value = value[end:]
		}
		body[key+"_parts"] = append(parts, value)
		delete(body, key)
	}
	return nil
}

func (c *Client) CreateKey(ctx context.Context, name, realName, email, profile string) error {
	b := data{"name_real": realName, "email": email}
	if profile != "" {
		b["profile"] = profile
	}
	_, err := c.request(ctx, "keys", name, b)
	return err
}

func (c *Client) Key(ctx context.Context, name string) (Key, error) {
	key, err := decode[Key](c.request(ctx, "keys", name, nil))
	if err != nil {
		return Key{}, err
	}
	if key.Fingerprint == "" {
		return Key{}, errors.New("missing fingerprint")
	}
	return key, nil
}

func (c *Client) Rotate(ctx context.Context, name string) error {
	if !resource.MatchString(name) {
		return errors.New("invalid key name")
	}
	_, err := c.logical.WriteWithContext(ctx, c.mount+"keys/"+name+"/rotate", data{})
	return err
}

func (c *Client) ImportPublic(ctx context.Context, name, armor, expectedFingerprint string) error {
	if expectedFingerprint == "" {
		return errors.New("expected fingerprint required")
	}
	_, err := c.request(ctx, "import/public", name, data{"public_key": armor, "expected_fingerprint": expectedFingerprint})
	return err
}

func (c *Client) PutKeyring(ctx context.Context, name string, k Keyring) error {
	body := data{"default_signer": k.DefaultSigner, "recipients": k.Recipients, "signers": k.Signers, "decryptors": k.Decryptors}
	if k.Revision > 0 {
		body["revision"] = k.Revision
	}
	_, err := c.request(ctx, "keyrings", name, body)
	return err
}

func (c *Client) PutRole(ctx context.Context, name string, r Role) error {
	body := data{"signing_key": r.SigningKey, "decryption_key": r.DecryptionKey, "keyring": r.Keyring}
	if r.UseDefaultSigner {
		body["use_default_signer"] = true
	}
	if r.MinimumValidSignatures > 0 {
		body["minimum_valid_signatures"] = r.MinimumValidSignatures
	}
	if r.Revision > 0 {
		body["revision"] = r.Revision
	}
	_, err := c.request(ctx, "roles", name, body)
	return err
}

func (c *Client) field(ctx context.Context, endpoint, name string, body data, key string) (string, error) {
	d, err := c.request(ctx, endpoint, name, body)
	if err != nil {
		return "", err
	}
	s, ok := d[key].(string)
	if !ok {
		return "", fmt.Errorf("missing or invalid %s in Vault response", key)
	}
	return s, nil
}

func (c *Client) ExportPublic(ctx context.Context, name string) (string, error) {
	return c.field(ctx, "export/public", name, nil, "public_key")
}

func (c *Client) Sign(ctx context.Context, name string, input []byte) (string, error) {
	return c.field(ctx, "sign", name, data{"input": base64.StdEncoding.EncodeToString(input), "format": "armor"}, "signature")
}

func (c *Client) Verify(ctx context.Context, name string, input []byte, signature string) (Verification, error) {
	return c.verify(ctx, "verify", name, input, signature)
}

func (c *Client) VerifyKeyring(ctx context.Context, name string, input []byte, signature string) (Verification, error) {
	return c.verify(ctx, "verify-keyring", name, input, signature)
}

func (c *Client) verify(ctx context.Context, endpoint, name string, input []byte, signature string) (Verification, error) {
	d, err := c.request(ctx, endpoint, name, data{"input": base64.StdEncoding.EncodeToString(input), "signature": signature, "format": "armor"})
	if err != nil {
		return Verification{}, err
	}
	return verification(d)
}

func verification(d data) (Verification, error) {
	valid, ok := d["valid"].(bool)
	signer, _ := d["signer"].(string)
	if !ok || (valid && signer == "") {
		return Verification{}, errors.New("invalid verification response")
	}
	return Verification{valid, signer}, nil
}

func (c *Client) encrypt(ctx context.Context, endpoint, name string, input []byte) (string, error) {
	return c.field(ctx, endpoint, name, data{"plaintext": base64.StdEncoding.EncodeToString(input), "format": "armor"}, "ciphertext")
}

func (c *Client) decrypt(ctx context.Context, endpoint, name, ciphertext string) ([]byte, error) {
	d, err := c.request(ctx, endpoint, name, data{"ciphertext": ciphertext, "format": "armor"})
	if err != nil {
		return nil, err
	}
	if endpoint == "decrypt-verify" {
		signer, _ := d["signer"].(string)
		if d["signed"] != true || d["verified"] != true || signer == "" {
			return nil, errors.New("missing trusted signer confirmation")
		}
	}
	return plaintext(d)
}

func (c *Client) Encrypt(ctx context.Context, key string, input []byte) (string, error) {
	return c.encrypt(ctx, "encrypt", key, input)
}

func (c *Client) Decrypt(ctx context.Context, key, ciphertext string) ([]byte, error) {
	return c.decrypt(ctx, "decrypt", key, ciphertext)
}

func (c *Client) SignEncrypt(ctx context.Context, role string, input []byte) (string, error) {
	return c.encrypt(ctx, "sign-encrypt", role, input)
}

func (c *Client) DecryptVerify(ctx context.Context, role, ciphertext string) ([]byte, error) {
	return c.decrypt(ctx, "decrypt-verify", role, ciphertext)
}

func (c *Client) EncryptKeyring(ctx context.Context, ring string, input []byte) (string, error) {
	return c.encrypt(ctx, "encrypt-keyring", ring, input)
}

func (c *Client) DecryptKeyring(ctx context.Context, ring, ciphertext string) ([]byte, error) {
	return c.decrypt(ctx, "decrypt-keyring", ring, ciphertext)
}
