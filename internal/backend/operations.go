package backend

import (
	"encoding/base64"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/jeremymefford/vault-pgp-plugin/internal/message"
)

func policyResult(out data, t *targets) data {
	out["pqc_policy_enforced"] = t.composite
	if !t.composite {
		out["warning"] = "classical OpenPGP operation"
	}
	return out
}

func (r *request) signedMessage(op string, cleartext bool) (data, error) {
	t, err := r.targets(op)
	if err != nil {
		return nil, err
	}
	if op == "sign" {
		input, err := r.binary("input", r.config.Plaintext)
		if err != nil {
			return nil, err
		}
		defer clear(input)
		signed, err := message.SignEmbedded(t.signer, input, t.composite, cleartext)
		if err != nil {
			return nil, problem("invalid signing input or unavailable signer")
		}
		defer clear(signed)
		if len(signed) > r.config.Message {
			return nil, problem("message size exceeds mount policy")
		}
		if cleartext {
			return policyResult(data{"message": string(signed)}, t), nil
		}
		out, err := r.encoded(signed, "message", t.composite)
		if err != nil {
			return nil, err
		}
		return policyResult(out, t), nil
	}
	var signed []byte
	if cleartext {
		text, e := r.payload("message", r.config.Message)
		if e != nil {
			return nil, e
		}
		signed = []byte(text)
	} else {
		signed, err = r.decode("message")
		if err != nil {
			return nil, err
		}
	}
	defer clear(signed)
	result, err := message.VerifyEmbedded(t.verifiers, signed, t.composite, cleartext)
	if err != nil || !result.Verified || result.Signer == "" {
		return policyResult(data{"valid": false}, t), nil
	}
	defer clear(result.Plaintext)
	if len(result.Plaintext) > r.config.Plaintext {
		return nil, problem("message exceeds mount policy")
	}
	return policyResult(data{"valid": true, "signer": result.Signer, "plaintext": base64.StdEncoding.EncodeToString(result.Plaintext)}, t), nil
}

// One ACL path fixes the operation, key and policy for every item. Bound
// aggregate results separately because compressed inputs may expand.
func (r *request) batch(op string) (data, error) {
	items, ok := r.fields.Raw["batch_input"].([]any)
	if !ok || len(items) < 1 || len(items) > 32 {
		return nil, problem("expected 1 to 32 batch items")
	}
	required := map[string][]string{"encrypt": {"plaintext"}, "decrypt": {"ciphertext"}, "sign": {"input"}, "verify": {"input", "signature"}}[op]
	inputBudget, outputBudget := 8<<20, 8<<20
	entries := make([]data, 0, len(items))
	for _, item := range items {
		m, ok := item.(data)
		if !ok || len(m) != len(required) {
			return nil, problem("invalid batch fields")
		}
		values := data{"format": r.str("format")}
		for _, field := range required {
			s, ok := m[field].(string)
			inputBudget -= len(s)
			if !ok || inputBudget < 0 {
				return nil, problem("invalid or oversized batch")
			}
			values[field] = s
		}
		entries = append(entries, values)
	}
	t, err := r.targets(op)
	if err != nil {
		return nil, err
	}
	results := make([]data, 0, len(items))
	for _, values := range entries {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		item := *r
		item.fields = &framework.FieldData{Schema: r.fields.Schema, Raw: values}
		out, err := item.run(op, t)
		if err != nil {
			return nil, err
		}
		for _, v := range out {
			if s, ok := v.(string); ok {
				outputBudget -= len(s)
			}
		}
		if outputBudget < 0 {
			return nil, problem("batch result too large")
		}
		results = append(results, out)
	}
	return policyResult(data{"batch_results": results}, t), nil
}
