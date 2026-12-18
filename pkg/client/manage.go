package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

func decode[T any](d data, err error) (T, error) {
	var value T
	if err != nil {
		return value, err
	}
	if d == nil {
		return value, errors.New("empty Vault response")
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return value, err
	}
	if err = json.Unmarshal(raw, &value); err != nil {
		var zero T
		return zero, err
	}
	return value, nil
}

type Config struct {
	PQCMode  string `json:"pqc_mode"`
	Revision int    `json:"revision"`
}

func (c *Client) Config(ctx context.Context) (Config, error) {
	return decode[Config](c.call(ctx, "config", nil))
}

// SetConfig uses the supplied revision as a compare-and-set precondition.
func (c *Client) SetConfig(ctx context.Context, cfg Config) (Config, error) {
	return decode[Config](c.call(ctx, "config", data{"pqc_mode": cfg.PQCMode, "revision": cfg.Revision}))
}

func (c *Client) Keyring(ctx context.Context, name string) (Keyring, error) {
	return decode[Keyring](c.request(ctx, "keyrings", name, nil))
}

func (c *Client) Role(ctx context.Context, name string) (Role, error) {
	return decode[Role](c.request(ctx, "roles", name, nil))
}

func (c *Client) list(ctx context.Context, kind string) ([]string, error) {
	s, err := c.logical.ListWithContext(ctx, c.mount+kind)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return []string{}, nil
	}
	result, err := decode[struct {
		Keys []string `json:"keys"`
	}](s.Data, nil)
	return result.Keys, err
}

func (c *Client) ListKeys(ctx context.Context) ([]string, error)     { return c.list(ctx, "keys") }
func (c *Client) ListRoles(ctx context.Context) ([]string, error)    { return c.list(ctx, "roles") }
func (c *Client) ListKeyrings(ctx context.Context) ([]string, error) { return c.list(ctx, "keyrings") }

func (c *Client) remove(ctx context.Context, kind, name string) error {
	if !resource.MatchString(name) {
		return errors.New("invalid OpenPGP resource name")
	}
	_, err := c.logical.DeleteWithContext(ctx, c.mount+kind+"/"+name)
	return err
}
func (c *Client) DeleteRole(ctx context.Context, name string) error {
	return c.remove(ctx, "roles", name)
}
func (c *Client) DeleteKeyring(ctx context.Context, name string) error {
	return c.remove(ctx, "keyrings", name)
}

// KeyChange fields correspond to the selected lifecycle operation.
// Revision must come from the latest Key read.
type KeyChange struct {
	Action                     string
	Revision                   int
	ExpectedFingerprint        string
	Reason, Subkey             string
	Profile, RealName, Email   string
	Expiration, RotationPeriod string
	Identity                   string
	Bits                       int
}

func (c *Client) ChangeKey(ctx context.Context, name string, change KeyChange) (Key, error) {
	if !resource.MatchString(name) || change.Revision < 1 {
		return Key{}, errors.New("valid key name and revision required")
	}
	body := data{"revision": change.Revision}
	action := change.Action
	switch action {
	case "disable", "enable", "archive", "distrust", "rotate":
	case "destroy", "approve":
		if change.ExpectedFingerprint == "" {
			return Key{}, errors.New("expected fingerprint required")
		}
		body["expected_fingerprint"] = change.ExpectedFingerprint
	case "revoke":
		body["reason"], body["subkey"] = change.Reason, change.Subkey
	case "migrate", "rotate-primary":
		body["name_real"], body["email"] = change.RealName, change.Email
		if change.Profile != "" {
			body["profile"] = change.Profile
		}
		if change.Expiration != "" {
			body["expiration"] = change.Expiration
		}
		if change.Bits > 0 {
			body["bits"] = change.Bits
		}
	case "config":
		body["rotation_period"] = change.RotationPeriod
	case "expire":
		body["expiration"] = change.Expiration
	case "identities":
		body["name_real"], body["email"] = change.RealName, change.Email
	case "identities/revoke":
		body["identity"] = change.Identity
	default:
		return Key{}, errors.New("invalid key action")
	}
	return decode[Key](c.call(ctx, "keys/"+name+"/"+action, body))
}

type CertificateInfo struct {
	Profile     string           `json:"profile"`
	Fingerprint string           `json:"fingerprint"`
	PQC         bool             `json:"pqc"`
	Identities  []string         `json:"identities"`
	Subkeys     []map[string]any `json:"subkeys"`
	Revoked     bool             `json:"revoked"`
}

func (c *Client) Inspect(ctx context.Context, public string) (CertificateInfo, error) {
	return decode[CertificateInfo](c.call(ctx, "inspect", data{"public_key": public, "format": "armor"}))
}

// InspectMessage returns unauthenticated envelope metadata.
func (c *Client) InspectMessage(ctx context.Context, ciphertext string) (map[string]any, error) {
	return c.call(ctx, "inspect/message", data{"ciphertext": ciphertext, "format": "armor"})
}

func (c *Client) Reencrypt(ctx context.Context, role, ciphertext string) (string, error) {
	return c.field(ctx, "reencrypt", role, data{"ciphertext": ciphertext, "format": "armor"}, "ciphertext")
}

func (c *Client) Recover(ctx context.Context, key string, generation int, fingerprint, ciphertext string) ([]byte, error) {
	if generation < 1 || fingerprint == "" {
		return nil, errors.New("generation and expected fingerprint required")
	}
	s, err := c.field(ctx, "recover", key, data{"generation": generation, "expected_fingerprint": fingerprint, "ciphertext": ciphertext, "format": "armor"}, "plaintext")
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// RetirePrimary removes the old primary's private material for every
// generation using that primary. Its public certificate remains available.
func (c *Client) RetirePrimary(ctx context.Context, name string, generation int, fingerprint string, revision int) error {
	if !resource.MatchString(name) || generation < 1 || fingerprint == "" || revision < 1 {
		return errors.New("name, generation, fingerprint and current revision required")
	}
	d, err := c.call(ctx, "keys/"+name+"/retire-primary", data{"generation": generation, "expected_fingerprint": fingerprint, "revision": revision})
	if err != nil {
		return err
	}
	fp, ok := d["fingerprint"].(string)
	if !ok || !strings.EqualFold(fp, fingerprint) || d["private_material_present"] != false {
		return errors.New("missing retirement confirmation")
	}
	return nil
}

func (c *Client) VerifyHistory(ctx context.Context, name string, generation int, fingerprint string, input []byte, signature string) (Verification, error) {
	if generation < 1 || fingerprint == "" {
		return Verification{}, errors.New("generation and fingerprint required")
	}
	d, err := c.request(ctx, "verify-history", name, data{"generation": generation, "expected_fingerprint": fingerprint, "input": base64.StdEncoding.EncodeToString(input), "signature": signature})
	if err != nil {
		return Verification{}, err
	}
	v, err := verification(d)
	if err == nil && v.Valid && !strings.EqualFold(v.Signer, fingerprint) {
		return Verification{}, errors.New("historical signer mismatch")
	}
	return v, err
}
