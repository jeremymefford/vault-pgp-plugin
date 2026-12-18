package backend

import (
	"slices"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const policyFields = "recovery_only_profiles allow_passphrase pqc_mode revision default_profile allow_legacy_encryption allow_legacy_decryption require_pqc_signatures allow_classical_fallback allow_mixed_recipients minimum_symmetric_cipher max_plaintext_bytes max_message_bytes max_certificate_bytes max_recipients max_bulk_certificates"

type policy struct {
	RecoveryOnlyProfiles                              []string
	Passphrase                                        bool
	DefaultProfile                                    string
	LegacyEncrypt, LegacyDecrypt, CompositeSignatures *bool
	MinimumCipher                                     string
	Plaintext, Message, Certificate, Recipients, Bulk int
}

func (c *config) defaults() {
	if c.RecoveryOnlyProfiles == nil {
		c.RecoveryOnlyProfiles = []string{"gnupg", "legacy-rsa"}
	}
	if c.DefaultProfile == "" {
		c.DefaultProfile = "pqc-hybrid"
	}
	if c.MinimumCipher == "" {
		c.MinimumCipher = "AES128"
	}
	if c.Plaintext == 0 {
		c.Plaintext = 4 << 20
	}
	if c.Message == 0 {
		c.Message = 8 << 20
	}
	if c.Certificate == 0 {
		c.Certificate = maxCertificate
	}
	if c.Recipients == 0 {
		c.Recipients = 32
	}
	if c.Bulk == 0 {
		c.Bulk = 50
	}
}
func (c config) valid() bool {
	return validProfiles(c.RecoveryOnlyProfiles) && validMode(c.Mode) && pq(c.DefaultProfile) && (c.MinimumCipher == "AES128" || c.MinimumCipher == "AES256") && c.Plaintext > 0 && c.Plaintext <= 4<<20 && c.Message > 0 && c.Message <= 8<<20 && c.Certificate > 0 && c.Certificate <= maxCertificate && c.Recipients > 0 && c.Recipients <= 32 && c.Bulk > 0 && c.Bulk <= 50
}
func (c config) legacyEncryption() bool {
	return c.Mode != "required" && (c.LegacyEncrypt == nil || *c.LegacyEncrypt)
}
func (c config) legacyDecryption() bool {
	return c.Mode != "required" && (c.LegacyDecrypt == nil || *c.LegacyDecrypt)
}
func (c config) pqSignatures() bool {
	return c.Mode == "required" || c.CompositeSignatures != nil && *c.CompositeSignatures
}
func (c config) cipher() string {
	if c.Mode == "required" {
		return "AES256"
	}
	return c.MinimumCipher
}
func (c config) view() data {
	return data{"recovery_only_profiles": slices.Clone(c.RecoveryOnlyProfiles), "allow_passphrase": c.Passphrase && c.Mode != "required", "pqc_mode": c.Mode, "revision": c.Revision, "default_profile": c.DefaultProfile, "allow_classical_fallback": false, "allow_mixed_recipients": false, "allow_legacy_encryption": c.legacyEncryption(), "allow_legacy_decryption": c.legacyDecryption(), "require_pqc_signatures": c.pqSignatures(), "minimum_symmetric_cipher": c.cipher(), "max_plaintext_bytes": c.Plaintext, "max_message_bytes": c.Message, "max_certificate_bytes": c.Certificate, "max_recipients": c.Recipients, "max_bulk_certificates": c.Bulk}
}
func checkedBool(v any) (bool, error) {
	switch v {
	case true, "true":
		return true, nil
	case false, "false":
		return false, nil
	}
	return false, problem("expected true or false")
}
func cryptoPolicy(r *request) (data, error) {
	if r.op == read {
		return r.config.view(), nil
	}
	c := r.config
	if err := r.checkRevision(c.Revision); err != nil {
		return nil, err
	}
	if r.has("recovery_only_profiles") {
		list, err := parseRestricted(r.fields.Raw["recovery_only_profiles"])
		if err != nil {
			return nil, err
		}
		c.RecoveryOnlyProfiles = list
	}
	if r.has("pqc_mode") {
		c.Mode = r.str("pqc_mode")
	}
	if r.has("allow_passphrase") {
		enabled, err := checkedBool(r.fields.Raw["allow_passphrase"])
		if err != nil || enabled && c.Mode == "required" {
			return nil, problem("password recipients require compatibility mode")
		}
		c.Passphrase = enabled
	}
	if c.Mode == "required" {
		c.Passphrase = false
	}
	if r.has("default_profile") {
		c.DefaultProfile = r.str("default_profile")
	}
	if r.has("minimum_symmetric_cipher") {
		c.MinimumCipher = r.str("minimum_symmetric_cipher")
	}
	for _, field := range []string{"allow_classical_fallback", "allow_mixed_recipients"} {
		if r.has(field) {
			v, err := checkedBool(r.fields.Raw[field])
			if err != nil || v {
				return nil, problem("automatic fallback and mixed recipients are forbidden")
			}
		}
	}
	for field, ptr := range map[string]**bool{"allow_legacy_encryption": &c.LegacyEncrypt, "allow_legacy_decryption": &c.LegacyDecrypt, "require_pqc_signatures": &c.CompositeSignatures} {
		if !r.has(field) {
			continue
		}
		v, err := checkedBool(r.fields.Raw[field])
		if err != nil {
			return nil, err
		}
		if c.Mode == "required" && (v != (field == "require_pqc_signatures")) {
			return nil, problem("incompatible with required mode")
		}
		*ptr = &v
	}
	for field, ptr := range map[string]*int{"max_plaintext_bytes": &c.Plaintext, "max_message_bytes": &c.Message, "max_certificate_bytes": &c.Certificate, "max_recipients": &c.Recipients, "max_bulk_certificates": &c.Bulk} {
		if r.has(field) {
			*ptr = r.num(field)
		}
	}
	if !c.valid() || c.Mode == "required" && r.has("minimum_symmetric_cipher") && c.MinimumCipher != "AES256" {
		return nil, problem("invalid profile, mode, cipher or resource limit")
	}
	c.Revision++
	if err := r.put("config/engine", c); err != nil {
		return nil, err
	}
	return c.view(), nil
}
func (r *request) targets(op string) (*targets, error) {
	t, err := r.selectTargets(op)
	if err != nil {
		return nil, err
	}
	if len(t.recipients) > r.config.Recipients {
		return nil, problem("recipient limit exceeded")
	}
	if !t.composite {
		if len(t.recipients) > 0 && !r.config.legacyEncryption() {
			return nil, problem("classical encryption disabled")
		}
		if (t.signer != nil || len(t.verifiers) > 0) && r.config.pqSignatures() {
			return nil, problem("composite signatures required")
		}
	}
	sourcePQ := t.composite
	if op == "reencrypt" {
		sourcePQ = t.sourceComposite
	}
	if len(t.decryptors) > 0 && !sourcePQ && !r.config.legacyDecryption() {
		return nil, problem("classical decryption disabled")
	}
	if !t.composite && len(t.recipients) > 0 {
		// For SEIPDv1 the cipher is inside the encrypted session packet.
		// Require every recipient to advertise AES256 so the provider's
		// preferred cipher can win the intersection.
		need256 := r.config.cipher() == "AES256"
		for _, e := range t.recipients {
			if e.PrimaryKey.PubKeyAlgo == packet.PubKeyAlgoRSA {
				need256 = true
			}
		}
		if need256 {
			for _, e := range t.recipients {
				sig, err := e.PrimarySelfSignature(time.Now(), nil)
				if err != nil || !slices.Contains(sig.PreferredSymmetric, uint8(packet.CipherAES256)) {
					return nil, problem("recipient does not advertise AES256")
				}
			}
		}
	}
	return t, nil
}

func (r *request) decode(field string) ([]byte, error) {
	raw, err := r.decodeRaw(field)
	if err == nil && len(raw) > r.config.Message {
		return nil, problem("message size exceeds mount policy")
	}
	return raw, err
}
func (r *request) encoded(raw []byte, field string, composite bool) (data, error) {
	if len(raw) > r.config.Message {
		return nil, problem("message size exceeds mount policy")
	}
	return r.encodeRaw(raw, field, composite)
}
