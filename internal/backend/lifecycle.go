package backend

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

func subkeyAction(action string) handler {
	return func(r *request) (data, error) {
		if r.str("fingerprint") == "" {
			return nil, problem("subkey fingerprint required")
		}
		switch action {
		case "expire":
			return r.change("expire-subkey")
		case "revoke":
			return r.change("revoke-subkey")
		default:
			return nil, problem("invalid subkey action")
		}
	}
}

func revokeIdentityID(r *request) (data, error) { return r.change("revoke-identity-id") }

func identityID(raw string) string { return fmt.Sprintf("%X", sha256.Sum256([]byte(raw))) }

func identityInfo(e *pgp.Entity) data {
	now := time.Now()
	ids := map[string]string{}
	states := map[string]string{}
	for name, id := range e.Identities {
		digest := identityID(name)
		ids[digest] = name
		sig, err := id.LatestValidSelfCertification(time.Time{}, nil)
		switch {
		case err != nil:
			states[digest] = "invalid"
		case id.Revoked(sig, now, nil):
			states[digest] = "revoked"
		case sig.CreationTime.After(now):
			states[digest] = "future"
		case sig.SigExpired(now):
			states[digest] = "expired"
		default:
			states[digest] = "valid"
		}
	}
	return data{"identities": identityNames(e), "ids": ids, "states": states}
}

func revokeByID(e *pgp.Entity, id string) error {
	for name := range e.Identities {
		if strings.EqualFold(identityID(name), id) {
			return cert.RevokeIdentity(e, name)
		}
	}
	return problem("unknown identity ID")
}

// Subkey validity can end at either the key or binding signature expiry.
func subkeyExpiry(k *packet.PublicKey, sig *packet.Signature) int64 {
	var expires int64
	if sig.KeyLifetimeSecs != nil && *sig.KeyLifetimeSecs > 0 {
		expires = k.CreationTime.Unix() + int64(*sig.KeyLifetimeSecs)
	}
	if sig.SigLifetimeSecs != nil && *sig.SigLifetimeSecs > 0 {
		expires = earliest(expires, sig.CreationTime.Unix()+int64(*sig.SigLifetimeSecs))
	}
	return expires
}

func earliest(a, b int64) int64 {
	if a == 0 || b != 0 && b < a {
		return b
	}
	return a
}

// A missing rotation policy is a legacy record. A positive period enabled
// both usages before the independent switches were introduced.
func (k *key) rotationEnabled() bool {
	if k.RotationEnabled != nil {
		return *k.RotationEnabled
	}
	return k.RotationPeriod > 0
}
func (k *key) rotateSigning() bool { return k.RotateSigningSubkeys == nil || *k.RotateSigningSubkeys }
func (k *key) rotateEncryption() bool {
	return k.RotateEncryptionSubkeys == nil || *k.RotateEncryptionSubkeys
}

func (r *request) configureRotation(k *key, creating bool) error {
	changed := false
	for field, dest := range map[string]*int64{"rotation_period": &k.RotationPeriod, "subkey_lifetime": &k.SubkeyLifetime, "renew_before": &k.RenewBefore} {
		if !r.has(field) {
			continue
		}
		seconds := r.num(field)
		if seconds < 0 || seconds > maxLifetime || field == "rotation_period" && !validPeriod(seconds) {
			return problem("invalid rotation duration")
		}
		*dest = int64(seconds)
		changed = true
	}
	for field, dest := range map[string]**bool{"rotation_enabled": &k.RotationEnabled, "rotate_signing_subkeys": &k.RotateSigningSubkeys, "rotate_encryption_subkeys": &k.RotateEncryptionSubkeys} {
		if !r.has(field) {
			continue
		}
		var value bool
		switch r.fields.Raw[field] {
		case true, "true":
			value = true
		case false, "false":
			value = false
		default:
			return problem("rotation switches must be true or false")
		}
		*dest = &value
		changed = true
	}
	if !changed && !creating {
		return problem("provide at least one rotation setting")
	}
	// Preserve the original period=0 disable operation. An explicit true
	// allows a lifetime-only schedule.
	if r.has("rotation_period") && k.RotationPeriod == 0 && !r.has("rotation_enabled") {
		k.RotationEnabled = nil
	}
	if k.RenewBefore > 0 && k.RenewBefore >= k.SubkeyLifetime {
		return problem("renew_before must be shorter than subkey_lifetime")
	}
	if k.rotationEnabled() {
		if !k.rotateSigning() && !k.rotateEncryption() {
			return problem("enable at least one subkey usage")
		}
		if k.RotationPeriod == 0 && k.SubkeyLifetime == 0 {
			return problem("rotation requires a period or subkey lifetime")
		}
	}
	return nil
}

func schedule(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	if err = r.checkRevision(k.Revision); err != nil {
		return nil, err
	}
	if !k.hasPrimary() || k.State != "active" {
		return nil, problem("active private primary required")
	}
	if err = r.configureRotation(k, false); err != nil {
		return nil, err
	}
	if r.config.recoveryOnly(k.Profile) && k.rotationEnabled() {
		return nil, restrictedProfile
	}
	return k.metadataAfterSave(r)
}

type deadlines struct{ sign, encrypt int64 }

func (d deadlines) next() int64 { return earliest(d.sign, d.encrypt) }

func (k *key) deadlines(e *pgp.Entity, now int64) deadlines {
	var d deadlines
	if !k.rotationEnabled() || !k.hasPrimary() || k.State != "active" || k.Expires > 0 && k.Expires <= now {
		return d
	}
	// Zero-time selection permits renewal when Vault was unavailable at expiry.
	// The subsequent rotation still requires a currently valid primary.
	due := func(key pgp.Key, ok bool) int64 {
		if !ok || key.IsPrimary() {
			return now
		}
		created := key.PublicKey.CreationTime.Unix()
		var at int64
		if k.RotationPeriod > 0 {
			at = created + k.RotationPeriod
		}
		expiry := subkeyExpiry(key.PublicKey, key.SelfSignature)
		if k.SubkeyLifetime > 0 {
			expiry = earliest(expiry, created+k.SubkeyLifetime)
		}
		if expiry > 0 {
			at = earliest(at, max(int64(1), expiry-k.RenewBefore))
		}
		if k.Expires > 0 && at >= k.Expires {
			return 0
		}
		return at
	}
	if k.rotateSigning() {
		d.sign = due(e.SigningKey(time.Time{}, nil))
	}
	if k.rotateEncryption() {
		d.encrypt = due(e.EncryptionKey(time.Time{}, nil))
	}
	return d
}

func (k *key) reschedule() error {
	k.NextRotation = 0
	if !k.rotationEnabled() || k.State != "active" || !k.hasPrimary() {
		return nil
	}
	e, err := k.entity(false)
	if err != nil {
		return err
	}
	k.NextRotation = k.deadlines(e, time.Now().Unix()).next()
	return nil
}

func (k *key) rotateScheduled(e *pgp.Entity) error {
	now := time.Now().Unix()
	d := k.deadlines(e, now)
	if d.next() == 0 {
		return problem("no scheduled subkeys")
	}
	// A previously committed deadline may be earlier than the newly derived
	// deadline, e.g. after adding a subkey on a legacy period-only schedule.
	cutoff := max(now, d.next())
	sign := d.sign > 0 && d.sign <= cutoff
	encrypt := d.encrypt > 0 && d.encrypt <= cutoff
	switch {
	case sign && encrypt:
		return cert.Rotate(e, k.Profile, uint32(k.SubkeyLifetime))
	case sign:
		return cert.AddSubkey(e, "sign", uint32(k.SubkeyLifetime))
	case encrypt:
		return cert.AddSubkey(e, "encrypt", uint32(k.SubkeyLifetime))
	default:
		return problem("no scheduled subkeys")
	}
}
