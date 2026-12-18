package client

import (
	"context"
	"encoding/base64"
	"errors"
	"unicode/utf8"
)

// VerifyInput pairs the original bytes with an armored detached signature.
type VerifyInput struct {
	Input     []byte
	Signature string
}

func (c *Client) BatchEncrypt(ctx context.Context, name string, items [][]byte) ([]string, error) {
	return batch(ctx, c, "encrypt", name, items, func(p []byte) map[string]string {
		return map[string]string{"plaintext": base64.StdEncoding.EncodeToString(p)}
	}, batchString("ciphertext"))
}

func (c *Client) BatchSign(ctx context.Context, name string, items [][]byte) ([]string, error) {
	return batch(ctx, c, "sign", name, items, func(p []byte) map[string]string {
		return map[string]string{"input": base64.StdEncoding.EncodeToString(p)}
	}, batchString("signature"))
}

func (c *Client) BatchDecrypt(ctx context.Context, name string, items []string) ([][]byte, error) {
	return batch(ctx, c, "decrypt", name, items, func(s string) map[string]string { return map[string]string{"ciphertext": s} }, plaintext)
}

// BatchVerify preserves input order. Check each result's Valid field.
func (c *Client) BatchVerify(ctx context.Context, name string, items []VerifyInput) ([]Verification, error) {
	return batch(ctx, c, "verify", name, items, func(i VerifyInput) map[string]string {
		return map[string]string{"input": base64.StdEncoding.EncodeToString(i.Input), "signature": i.Signature}
	}, verification)
}

func batchString(field string) func(data) (string, error) {
	return func(d data) (string, error) {
		value, ok := d[field].(string)
		if !ok || value == "" {
			return "", errors.New("missing batch result field")
		}
		return value, nil
	}
}

// A batch is one Vault operation. Never retry individual items or return a
// partial result if the count or any element is malformed.
func batch[I, O any](ctx context.Context, c *Client, op, name string, items []I, encode func(I) map[string]string, parse func(data) (O, error)) ([]O, error) {
	if len(items) == 0 || len(items) > 32 {
		return nil, errors.New("expected 1 to 32 batch items")
	}
	input := make([]map[string]string, len(items))
	budget := 8 << 20
	for i, item := range items {
		input[i] = encode(item)
		for _, s := range input[i] {
			budget -= len(s)
			if budget < 0 || !utf8.ValidString(s) {
				return nil, errors.New("oversized or invalid batch input")
			}
		}
	}
	d, err := c.request(ctx, "batch/"+op, name, data{"batch_input": input, "format": "armor"})
	if err != nil {
		return nil, err
	}
	values, ok := d["batch_results"].([]any)
	if !ok || len(values) != len(items) {
		return nil, errors.New("invalid batch result count")
	}
	out := make([]O, len(items))
	for i, value := range values {
		m, ok := value.(data)
		if !ok {
			return nil, errors.New("invalid batch result")
		}
		out[i], err = parse(m)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
