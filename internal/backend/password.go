package backend

import (
	"encoding/base64"

	"github.com/jeremymefford/vault-pgp-plugin/internal/message"
)

// Password recipients have no identity or trust binding. Keep this separate
// from public-key operations and require an explicit compatibility mount.
func passwordMessage(encrypt bool) handler {
	return func(r *request) (data, error) {
		if r.strict() || !r.config.Passphrase {
			return nil, problem("password recipients disabled")
		}
		value, ok := r.fields.Raw["passphrase"].(string)
		if !ok || len(value) < 16 || len(value) > 4096 {
			return nil, problem("strong passphrase of 16 to 4096 bytes required")
		}
		pw := []byte(value)
		defer clear(pw)
		var out data
		if encrypt {
			plain, err := r.binary("plaintext", r.config.Plaintext)
			if err != nil {
				return nil, err
			}
			defer clear(plain)
			cipher, err := message.EncryptPassphrase(plain, pw)
			if err != nil {
				return nil, problem("passphrase encryption failed")
			}
			out, err = r.encoded(cipher, "ciphertext", true)
			if err != nil {
				return nil, err
			}
		} else {
			raw, err := r.decode("ciphertext")
			if err != nil {
				return nil, err
			}
			plain, err := message.DecryptPassphrase(raw, pw)
			defer clear(plain)
			if err != nil || len(plain) > r.config.Plaintext {
				return nil, problem("passphrase decryption failed")
			}
			out = data{"plaintext": base64.StdEncoding.EncodeToString(plain)}
		}
		out["warning"] = "Password recipient only. No signer or composite recipient authentication."
		return out, nil
	}
}
