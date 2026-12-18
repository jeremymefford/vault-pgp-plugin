package client

import (
	"context"
	"encoding/base64"
	"errors"
)

// VerifiedMessage contains plaintext only when Vault has verified the signature.
type VerifiedMessage struct {
	Verification
	Plaintext []byte `json:"plaintext"`
}

func (c *Client) SignEmbedded(ctx context.Context, name string, input []byte) (string, error) {
	return c.field(ctx, "sign-embedded", name, data{"input": base64.StdEncoding.EncodeToString(input)}, "message")
}

func (c *Client) SignCleartext(ctx context.Context, name string, input []byte) (string, error) {
	return c.field(ctx, "sign-cleartext", name, data{"input": base64.StdEncoding.EncodeToString(input)}, "message")
}

func (c *Client) VerifyEmbedded(ctx context.Context, name, message string) (VerifiedMessage, error) {
	return c.verifyMessage(ctx, "verify-embedded", name, message)
}

func (c *Client) VerifyKeyringEmbedded(ctx context.Context, name, message string) (VerifiedMessage, error) {
	return c.verifyMessage(ctx, "verify-keyring-embedded", name, message)
}

func (c *Client) VerifyCleartext(ctx context.Context, name, message string) (VerifiedMessage, error) {
	return c.verifyMessage(ctx, "verify-cleartext", name, message)
}

func (c *Client) VerifyKeyringCleartext(ctx context.Context, name, message string) (VerifiedMessage, error) {
	return c.verifyMessage(ctx, "verify-keyring-cleartext", name, message)
}

func (c *Client) verifyMessage(ctx context.Context, endpoint, name, message string) (VerifiedMessage, error) {
	d, err := c.request(ctx, endpoint, name, data{"message": message})
	if err != nil {
		return VerifiedMessage{}, err
	}
	v, err := verification(d)
	if err != nil || !v.Valid {
		return VerifiedMessage{}, err
	}
	pt, err := plaintext(d)
	if err != nil {
		return VerifiedMessage{}, err
	}
	return VerifiedMessage{Verification: v, Plaintext: pt}, nil
}

func plaintext(d data) ([]byte, error) {
	encoded, ok := d["plaintext"].(string)
	if !ok {
		return nil, errors.New("missing plaintext")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	return raw, nil
}
