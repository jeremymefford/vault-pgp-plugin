package backend

import (
	"encoding/base64"
	"strings"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
	"github.com/jeremymefford/vault-pgp-plugin/internal/message"
)

// Vault caps individual JSON strings separately from HTTP request size.
// Join a bounded number of transport fragments before any OpenPGP processing.
func (r *request) payload(field string, max int) (string, error) {
	const invalid = problem("missing, ambiguous or oversized input")
	if r.has(field) {
		s, ok := r.fields.Raw[field].(string)
		if !ok || r.has(field+"_parts") || len(s) > max {
			return "", invalid
		}
		return s, nil
	}
	values, ok := r.fields.Raw[field+"_parts"].([]any)
	if !ok || len(values) == 0 || len(values) > 32 {
		return "", invalid
	}
	var out strings.Builder
	for _, v := range values {
		s, ok := v.(string)
		if !ok || len(s) == 0 || len(s) > 1<<20 || out.Len()+len(s) > max {
			return "", invalid
		}
		out.WriteString(s)
	}
	return out.String(), nil
}

func (r *request) binary(field string, max int) ([]byte, error) {
	encoded, err := r.payload(field, base64.StdEncoding.EncodedLen(max)+2)
	if err != nil {
		return nil, problem("missing or oversized input")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) > max {
		return nil, problem("invalid base64 input or size")
	}
	return raw, nil
}
func (r *request) decodeRaw(field string) ([]byte, error) {
	switch r.str("format") {
	case "", "armor":
		encoded, err := r.payload(field, 16<<20)
		if err != nil {
			return nil, err
		}
		raw, err := message.Decode(encoded, field == "signature")
		if err != nil {
			return nil, problem("invalid OpenPGP armor")
		}
		return raw, nil
	case "binary":
		return r.binary(field, 8<<20)
	}
	return nil, problem("format must be armor or binary")
}
func (r *request) encodeRaw(raw []byte, field string, composite bool) (data, error) {
	switch r.str("format") {
	case "", "armor":
		out, err := message.Encode(raw, field == "signature", !composite)
		if err != nil {
			return nil, problem("cannot encode result")
		}
		return data{field: out}, nil
	case "binary":
		return data{field: base64.StdEncoding.EncodeToString(raw)}, nil
	}
	return nil, problem("format must be armor or binary")
}
func inspectMessage(r *request) (data, error) {
	raw, err := r.decode("ciphertext")
	if err != nil {
		return nil, err
	}
	out, err := message.Inspect(raw)
	if err != nil {
		return nil, problem("unsupported or malformed message")
	}
	return out, nil
}

// Target selection is path-bound. No caller-supplied key or recipient
// overrides are accepted on application routes.
type targets struct {
	minimum                           int
	recipients, verifiers, decryptors []*pgp.Entity
	signer                            *pgp.Entity
	composite                         bool
	sourceComposite                   bool
}

func (r *request) selectTargets(op string) (*targets, error) {
	r.cryptoSecond = time.Now().Unix()
	var g ring
	minimum := 1
	var sign pin
	switch {
	case op == "recover":
		current, old, err := r.generation()
		if err != nil {
			return nil, err
		}
		if r.strict() && !pq(old.Profile) {
			return nil, problem("classical recovery requires an explicitly enabled migration mode")
		}
		if !matches(old.Fingerprint, r.str("expected_fingerprint")) || (current.State != "active" && current.State != "archived") {
			return nil, problem("recovery requires matching fingerprint and eligible state")
		}
		e, err := old.entity(true)
		if err != nil {
			return nil, err
		}
		return &targets{decryptors: []*pgp.Entity{e}, composite: pq(old.Profile)}, nil
	case strings.HasSuffix(op, "-keyring"):
		group, err := r.ring(r.name)
		if err != nil {
			return nil, err
		}
		g = *group
	case op == "sign-encrypt" || op == "decrypt-verify" || op == "reencrypt":
		v, err := r.role(r.name)
		if err != nil {
			return nil, err
		}
		minimum = max(1, v.MinimumValidSignatures)
		if v.bound == nil {
			return nil, problem("role has no bound ring")
		}
		g = *v.bound
		if op == "sign-encrypt" {
			if v.SigningKey.Name == "" {
				return nil, problem("role has no signing key")
			}
			sign = v.SigningKey
		} else {
			if v.DecryptionKey.Name == "" {
				return nil, problem("role has no decryption key")
			}
			g.Decryptors = []pin{v.DecryptionKey}
		}
	default:
		k, err := r.key(r.name)
		if err != nil {
			return nil, err
		}
		p := pin{r.name, k.Fingerprint}
		switch op {
		case "sign":
			sign = p
		case "encrypt":
			g.Recipients = []pin{p}
		case "decrypt":
			g.Decryptors = []pin{p}
		case "verify":
			g.Signers = []pin{p}
		}
	}
	t := &targets{minimum: minimum}
	var seen bool
	resolve := func(pins []pin, private, decrypt bool) ([]*pgp.Entity, error) {
		if len(pins) == 0 {
			return nil, problem("no eligible keys for operation")
		}
		out := make([]*pgp.Entity, 0, len(pins))
		for _, p := range pins {
			e, err := r.resolve(p, private)
			if err != nil {
				return nil, err
			}
			profile, err := cert.Profile(e)
			if err != nil {
				return nil, problem("unsupported certificate profile")
			}
			if !decrypt && r.config.recoveryOnly(profile) {
				return nil, restrictedProfile
			}
			composite := pq(profile)
			if seen && composite != t.composite {
				return nil, problem("cannot mix classical and composite keys")
			}
			seen, t.composite = true, composite
			out = append(out, e)
		}
		return out, nil
	}
	var err error
	if sign.Name != "" {
		signers, err := resolve([]pin{sign}, true, false)
		if err != nil {
			return nil, err
		}
		t.signer = signers[0]
	}
	if strings.Contains(op, "encrypt") {
		t.recipients, err = resolve(g.Recipients, false, false)
		if err != nil {
			return nil, err
		}
	}
	if strings.Contains(op, "verify") {
		t.verifiers, err = resolve(g.Signers, false, false)
		if err != nil {
			return nil, err
		}
	}
	if op == "reencrypt" {
		// Re-encryption can upgrade a classical source to composite recipients
		// on a migration mount. Never allow the reverse.
		e, err := r.resolve(g.Decryptors[0], true)
		if err != nil {
			return nil, err
		}
		source, err := cert.Profile(e)
		if err != nil {
			return nil, problem("unsupported source profile")
		}
		t.sourceComposite = pq(source)
		if t.sourceComposite && !t.composite {
			return nil, problem("re-encryption downgrade forbidden")
		}
		t.decryptors = []*pgp.Entity{e}
	} else if strings.HasPrefix(op, "decrypt") {
		t.decryptors, err = resolve(g.Decryptors, true, true)
		if err != nil {
			return nil, err
		}
	}
	return t, nil
}
func (r *request) crypto(op string) (data, error) {
	t, err := r.targets(op)
	if err != nil {
		return nil, err
	}
	out, err := r.run(op, t)
	if err != nil {
		return nil, err
	}
	if op == "reencrypt" {
		out["source_pqc_policy_enforced"] = t.sourceComposite
	}
	return policyResult(out, t), nil
}
func (r *request) run(op string, t *targets) (data, error) {
	strict := t.composite
	var input []byte
	var err error
	switch op {
	case "sign", "verify", "verify-keyring":
		input, err = r.binary("input", r.config.Plaintext)
		if err != nil {
			return nil, err
		}
		defer clear(input)
		if op == "sign" {
			sig, err := message.Sign(t.signer, input, strict)
			if err != nil {
				return nil, problem("signing failed")
			}
			return r.encoded(sig, "signature", strict)
		}
		sig, err := r.decode("signature")
		if err != nil {
			return nil, err
		}
		v, err := message.Verify(t.verifiers, input, sig, strict)
		if err != nil {
			return data{"valid": false}, nil
		}
		return data{"valid": v.Verified, "signer": v.Signer}, nil
	case "decrypt", "decrypt-keyring", "decrypt-verify", "recover", "reencrypt":
		raw, err := r.decode("ciphertext")
		if err != nil {
			return nil, err
		}
		sourceStrict := strict
		if op == "reencrypt" {
			sourceStrict = t.sourceComposite
		}
		result, err := message.Decrypt(t.decryptors, t.verifiers, raw, sourceStrict, op == "decrypt-verify")
		if err != nil {
			return nil, problem("decryption or signature verification failed")
		}
		input = result.Plaintext
		defer clear(input)
		if len(input) > r.config.Plaintext || r.config.cipher() == "AES256" && result.CipherBits != 256 || op == "decrypt-verify" && len(result.VerifiedSigners) < t.minimum {
			return nil, problem("decryption or signature verification failed")
		}
		if op != "reencrypt" {
			return data{"plaintext": base64.StdEncoding.EncodeToString(input), "verified_signers": result.VerifiedSigners, "signed": result.Signed, "verified": result.Verified, "signer": result.Signer, "recipient": result.Recipient}, nil
		}
		if result.Signed {
			return nil, problem("re-encryption would remove an embedded signature")
		}
	default:
		input, err = r.binary("plaintext", r.config.Plaintext)
		if err != nil {
			return nil, err
		}
		defer clear(input)
	}
	cipher, err := message.Encrypt(t.recipients, t.signer, input, strict)
	if err != nil {
		return nil, problem("encryption failed")
	}
	return r.encoded(cipher, "ciphertext", strict)
}
