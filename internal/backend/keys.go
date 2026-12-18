package backend

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"slices"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

const maxLifetime = 10 * 366 * 86400

func (r *request) generate(defaultProfile string, subkeyLifetime int64) (*pgp.Entity, string, error) {
	profile := r.str("profile")
	if profile == "" {
		profile = defaultProfile
	}
	if r.config.recoveryOnly(profile) {
		return nil, "", restrictedProfile
	}
	if !pq(profile) && r.config.Mode != "permissive" {
		return nil, "", problem("classical key generation requires permissive mode")
	}
	name, email := r.str("name_real"), r.str("email")
	if name == "" {
		name = r.name
	}
	ttl := r.num("expiration")
	if ttl < 0 || ttl > maxLifetime || len(name) > 256 || len(email) > 254 {
		return nil, "", problem("invalid identity or expiration")
	}
	if subkeyLifetime == 0 {
		subkeyLifetime = int64(ttl)
	}
	e, err := cert.GenerateWithSubkeyLifetime(profile, name, email, r.num("bits"), uint32(ttl), uint32(subkeyLifetime))
	if err != nil {
		return nil, "", problem("invalid key profile, identity or parameters")
	}
	return e, profile, nil
}
func keyEndpoint(r *request) (data, error) {
	k, err := r.findKey(r.name)
	if err != nil {
		return nil, err
	}
	if r.op == read {
		if k == nil {
			return nil, nil
		}
		return r.keyView(k), nil
	}
	if k != nil {
		return nil, problem("key name already in use")
	}
	k = &key{Schema: schema, Name: r.name, Kind: "managed", State: "active"}
	if err = r.configureRotation(k, true); err != nil {
		return nil, err
	}
	exportable, err := r.exportable()
	if err != nil {
		return nil, err
	}
	e, p, err := r.generate(r.config.DefaultProfile, k.SubkeyLifetime)
	if err != nil {
		return nil, err
	}
	k.Exportable, k.Profile = exportable, p
	if err = k.setEntity(e); err != nil {
		return nil, err
	}
	k.advance("generate")
	return k.metadataAfterSave(r)
}
func (k *key) metadataAfterSave(r *request) (data, error) {
	previous := k.NextRotation
	if err := k.reschedule(); err != nil {
		return nil, err
	}
	// A manual add must not postpone an existing period-only schedule.
	if r.has("usage") && k.SubkeyLifetime == 0 && k.NextRotation != 0 {
		k.NextRotation = earliest(previous, k.NextRotation)
	}
	if err := r.save(k); err != nil {
		return nil, err
	}
	return r.keyView(k), nil
}
func (r *request) certificateBytes(field string) ([]byte, error) {
	value := r.str(field)
	if field == "public_key" {
		var err error
		value, err = r.payload(field, maxCertificate*2)
		if err != nil {
			return nil, err
		}
	}
	if len(value) == 0 || len(value) > maxCertificate*2 {
		return nil, problem("missing or oversized OpenPGP material")
	}
	switch r.str("format") {
	case "", "armor":
		return []byte(value), nil
	case "binary":
		raw, err := base64.StdEncoding.Strict().DecodeString(value)
		if err == nil && len(raw) <= maxCertificate {
			return raw, nil
		}
	}
	return nil, problem("expected armor or base64 binary")
}
func (r *request) parseImport(kind string) (*pgp.Entity, error) {
	field := "public_key"
	var passphrase []byte
	if kind != "public" {
		field = "private_key"
		passphrase = []byte(r.str("passphrase"))
		defer clear(passphrase)
	}
	raw, err := r.certificateBytes(field)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var e *pgp.Entity
	if kind == "subkeys" {
		e, err = cert.ParseSubkeys(raw, passphrase)
	} else if kind == "private" {
		e, err = cert.ParseProtected(raw, passphrase)
	} else {
		e, err = cert.Parse(raw, false, nil)
	}
	if err != nil {
		return nil, problem("invalid or unsupported key material or passphrase")
	}
	if encoded, eerr := cert.Serialize(e, kind != "public"); eerr != nil || len(encoded) > r.config.Certificate {
		clear(encoded)
		return nil, problem("import exceeds mount certificate limit")
	} else {
		clear(encoded)
	}
	return e, nil
}
func inspect(r *request) (data, error) {
	e, err := r.parseImport("public")
	if err != nil {
		return nil, err
	}
	profile, err := cert.Profile(e)
	if err != nil {
		return nil, problem("unsupported certificate")
	}
	return data{"profile": profile, "fingerprint": fingerprint(e), "pqc": pq(profile), "subkeys": subkeyList(e), "identities": identityNames(e), "revoked": e.Revoked(time.Now())}, nil
}
func importKey(kind string) handler {
	return func(r *request) (data, error) {
		if old, err := r.findKey(r.name); err != nil {
			return nil, err
		} else if old != nil {
			return nil, problem("key name already in use")
		}
		e, err := r.parseImport(kind)
		if err != nil {
			return nil, err
		}
		profile, err := cert.Profile(e)
		if err != nil {
			return nil, problem("unsupported key profile")
		}
		k := &key{Schema: schema, Name: r.name, Kind: "public", Profile: profile, State: "pending"}
		if kind != "public" {
			k.Kind = "imported"
			if e.PrivateKey.Dummy() {
				k.Kind = "subkeys-only"
			}
			k.Exportable, err = r.exportable()
			if err != nil {
				return nil, err
			}
		}
		if k.Exportable && !cert.FitsExportBudget(e) {
			return nil, problem("too many subkeys for protected export")
		}
		if err = k.setEntity(e); err != nil {
			return nil, err
		}
		if expected := r.str("expected_fingerprint"); expected != "" {
			if !matches(k.Fingerprint, expected) {
				return nil, problem("unexpected primary fingerprint")
			}
			k.State = "active"
		}
		if e.Revoked(time.Now()) {
			k.State = "revoked"
		}
		k.advance("import")
		return k.metadataAfterSave(r)
	}
}

func exportPublic(r *request) (data, error) {
	_, k, err := r.generation()
	if err != nil {
		return nil, err
	}
	e, err := k.entity(false)
	if err != nil {
		return nil, err
	}
	armor, err := cert.Armor(e)
	if err != nil {
		return nil, problem("unable to serialize certificate")
	}
	return data{"public_key": armor, "fingerprint": k.Fingerprint}, nil
}
func subkeyList(e *pgp.Entity) []data {
	out := []data{}
	now := time.Now()
	enc, _ := e.EncryptionKey(now, nil)
	sign, _ := e.SigningKey(now, nil)
	for i := range e.Subkeys {
		s := &e.Subkeys[i]
		sig, err := s.LatestValidBindingSignature(time.Time{}, nil)
		if err != nil {
			continue
		}
		out = append(out, data{
			"fingerprint": fmt.Sprintf("%X", s.PublicKey.Fingerprint), "algorithm_id": int(s.PublicKey.PubKeyAlgo),
			"created": s.PublicKey.CreationTime.Unix(), "expires": subkeyExpiry(s.PublicKey, sig),
			"sign": sig.FlagSign, "encrypt": sig.FlagEncryptCommunications || sig.FlagEncryptStorage,
			"selected": enc.PublicKey == s.PublicKey || sign.PublicKey == s.PublicKey,
			"revoked":  s.Revoked(sig, now), "expired": s.Expired(sig, now),
		})
	}
	return out
}
func subkeys(r *request) (data, error) {
	if r.op == write {
		return r.change("add-subkey")
	}
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	e, err := k.entity(false)
	if err != nil {
		return nil, err
	}
	return data{"subkeys": subkeyList(e)}, nil
}
func identityNames(e *pgp.Entity) []string {
	names := make([]string, 0, len(e.Identities))
	for name := range e.Identities {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
func identities(r *request) (data, error) {
	if r.op == write {
		return r.change("identity")
	}
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	e, err := k.entity(false)
	if err != nil {
		return nil, err
	}
	return identityInfo(e), nil
}
func validPeriod(n int) bool { return n == 0 || n >= 86400 && n <= maxLifetime }
func (r *request) change(action string) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	if err = r.checkRevision(k.Revision); err != nil {
		return nil, err
	}
	switch action {
	case "disable":
		if k.State != "active" {
			return nil, problem("only active keys may be disabled")
		}
		k.State = "disabled"
	case "enable":
		if k.State != "disabled" {
			return nil, problem("only disabled keys may be enabled")
		}
		k.State = "active"
	case "distrust":
		if k.State != "active" && k.State != "disabled" && k.State != "pending" {
			return nil, problem("invalid trust transition")
		}
		k.State = "distrusted"
	case "approve":
		if (k.State != "pending" && k.State != "distrusted") || !matches(k.Fingerprint, r.str("expected_fingerprint")) {
			return nil, problem("approval requires a pending or distrusted key and matching fingerprint")
		}
		k.State = "active"
	case "archive":
		if k.State != "disabled" && k.State != "revoked" {
			return nil, problem("disable or revoke before archiving")
		}
		k.State = "archived"
		k.NextRotation = 0
	case "destroy":
		if k.State == "destroyed" && matches(k.Fingerprint, r.str("expected_fingerprint")) {
			return k.metadata(), r.collect(k.Name)
		}
		if k.State != "archived" || !matches(k.Fingerprint, r.str("expected_fingerprint")) {
			return nil, problem("destruction requires an archived key and matching fingerprint")
		}
		// Purge historical secret material first. On a storage error the
		// archived state remains retryable, never falsely marked destroyed.
		for _, v := range k.History {
			if err = r.store.Delete(r.ctx, "history/"+k.Name+"/"+v.Fingerprint); err != nil {
				return nil, err
			}
		}
		k.dropSecret()
		k.Exportable = false
		k.State = "destroyed"
	case "rotate-primary", "migrate":
		if k.State != "active" || !k.hasPrimary() {
			return nil, problem("active private key required")
		}
		profile := r.config.DefaultProfile
		if k.Profile == "pqc-high" {
			profile = k.Profile
		}
		e, p, err := r.generate(profile, k.SubkeyLifetime)
		if err != nil {
			return nil, err
		}
		if action == "migrate" && !pq(p) {
			return nil, problem("migration requires a composite key")
		}
		if (pq(k.Profile) && !pq(p)) || (k.Profile == "pqc-high" && p != k.Profile) {
			return nil, problem("primary key downgrade forbidden")
		}
		if err = r.put("history/"+k.Name+"/"+k.Fingerprint, k); err != nil {
			return nil, err
		}
		if err = k.setEntity(e); err != nil {
			return nil, err
		}
		k.Profile, k.Kind, k.Exportable = p, "managed", false
		k.advance(action)
	default:
		if err := r.editCertificate(k, action); err != nil {
			return nil, err
		}
	}
	return k.metadataAfterSave(r)
}
func (r *request) editCertificate(k *key, action string) error {
	if !k.hasPrimary() {
		return problem("private primary required")
	}
	revoking := action == "revoke" || action == "revoke-subkey"
	if k.State != "active" && !(revoking && k.State == "disabled") {
		return problem("key is inactive")
	}
	if r.config.recoveryOnly(k.Profile) && !revoking && action != "revoke-identity-id" && action != "revoke-identity" {
		return restrictedProfile
	}
	if !pq(k.Profile) && r.strict() && !revoking {
		return problem("composite keys required")
	}
	e, err := k.entity(true)
	if err != nil {
		return err
	}
	switch action {
	case "add-subkey":
		usage := r.fields.Get("usage").([]string)
		ttl := r.num("expiration")
		if len(usage) != 1 || ttl < 0 || ttl > maxLifetime {
			return problem("expected one usage and a valid expiration")
		}
		if !r.has("expiration") {
			ttl = int(k.SubkeyLifetime)
		}
		err = cert.AddSubkey(e, usage[0], uint32(ttl))
		if err == nil {
			due := k.NextRotation
			k.advance(action)
			k.NextRotation = due
		}
	case "rotate":
		err = cert.Rotate(e, k.Profile, uint32(k.SubkeyLifetime))
		if err == nil {
			k.advance(action)
		}
	case "auto":
		err = k.rotateScheduled(e)
		if err == nil {
			k.advance("rotate")
		}
	case "expire-subkey":
		ttl := r.num("expiration")
		if !r.has("expiration") || ttl < 0 || ttl > maxLifetime {
			return problem("invalid expiration")
		}
		err = cert.ExpireSubkey(e, r.str("fingerprint"), uint32(ttl))
	case "revoke", "revoke-subkey":
		if len(r.str("reason")) > 256 {
			return problem("revocation reason too long")
		}
		var target string
		if action == "revoke-subkey" {
			target = r.str("fingerprint")
		} else {
			target = r.str("subkey")
		}
		err = cert.Revoke(e, target, r.str("reason"))
		if target == "" {
			k.State = "revoked"
			k.NextRotation = 0
		}
	case "identity":
		if len(r.str("name_real")) > 256 || len(r.str("email")) > 254 {
			return problem("identity too long")
		}
		err = cert.AddIdentity(e, r.str("name_real"), r.str("email"))
	case "revoke-identity-id":
		err = revokeByID(e, r.str("id"))
	case "revoke-identity":
		err = cert.RevokeIdentity(e, r.str("identity"))
	case "expire":
		ttl := r.num("expiration")
		if !r.has("expiration") || ttl < 0 || ttl > maxLifetime {
			return problem("invalid expiration")
		}
		err = cert.Expire(e, uint32(ttl))
	default:
		return problem("unknown key operation")
	}
	if err != nil {
		return problem("certificate operation rejected")
	}
	if k.Exportable && (action == "add-subkey" || action == "rotate" || action == "auto") && !cert.FitsExportBudget(e) {
		return problem("replace the primary before exceeding the protected export work limit")
	}
	return k.setEntity(e)
}

func (b *backend) periodic(ctx context.Context, req *logical.Request) error {
	if !b.WriteSafeReplicationState() {
		return nil
	}
	names, err := req.Storage.List(ctx, "keys/")
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := b.rotateDue(ctx, req.Storage, name); err != nil {
			b.Logger().Warn("automatic subkey rotation failed", "key", name)
		}
	}
	return nil
}
func (b *backend) rotateDue(ctx context.Context, s logical.Storage, name string) error {
	defer b.acquire("keys/"+name, name, true)()
	r := &request{ctx: ctx, store: s, name: name}
	k, err := r.key(name)
	if err != nil {
		return err
	}
	if k.State != "active" || k.NextRotation == 0 || k.NextRotation > time.Now().Unix() {
		return nil
	}
	if err = r.readConfig(); err != nil {
		return err
	}
	if r.config.recoveryOnly(k.Profile) {
		return nil
	}
	if !k.rotationEnabled() || !k.hasPrimary() || k.Expires > 0 && k.Expires <= time.Now().Unix() {
		k.NextRotation = 0
		return r.save(k)
	}
	if err = r.editCertificate(k, "auto"); err != nil {
		return err
	}
	if err = k.reschedule(); err != nil {
		return err
	}
	return r.save(k)
}

func updatePublic(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	if err = r.checkRevision(k.Revision); err != nil {
		return nil, err
	}
	if k.Kind != "public" || k.State == "destroyed" || k.State == "archived" {
		return nil, problem("public certificate required")
	}
	e, err := k.entity(false)
	if err != nil {
		return nil, err
	}
	raw, err := r.certificateBytes("public_key")
	if err != nil {
		return nil, err
	}
	updated, err := cert.Update(e, raw)
	if err != nil {
		return nil, problem("invalid certificate update")
	}
	if err = k.setEntity(updated); err != nil {
		return nil, err
	}
	if len(k.Public) > r.config.Certificate {
		return nil, problem("updated certificate exceeds mount policy")
	}
	if updated.Revoked(time.Now()) {
		k.State = "revoked"
	}
	return k.metadataAfterSave(r)
}
func importRevocation(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	if err = r.checkRevision(k.Revision); err != nil {
		return nil, err
	}
	if k.State == "destroyed" || k.State == "archived" {
		return nil, problem("inactive key")
	}
	e, err := k.entity(k.hasSecret())
	if err != nil {
		return nil, err
	}
	raw, err := r.certificateBytes("revocation")
	if err != nil {
		return nil, err
	}
	if err = cert.ApplyRevocation(e, raw); err != nil {
		return nil, problem("invalid primary revocation")
	}
	if err = k.setEntity(e); err != nil {
		return nil, err
	}
	k.State = "revoked"
	k.NextRotation = 0
	return k.metadataAfterSave(r)
}
func exportRevocation(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	if !k.hasPrimary() || k.State != "active" || len(r.str("reason")) > 256 {
		return nil, problem("cannot issue revocation")
	}
	e, err := k.entity(true)
	if err != nil {
		return nil, err
	}
	token, err := cert.Revocation(e, r.str("reason"))
	if err != nil {
		return nil, problem("cannot issue revocation")
	}
	return data{"revocation": token, "fingerprint": k.Fingerprint}, nil
}

func (k *key) hasPrimary() bool { return k.Kind == "managed" || k.Kind == "imported" }

// Do not interpret truthy numbers or arbitrary strings as authorization.
func (r *request) exportable() (bool, error) {
	if !r.has("exportable") {
		return false, nil
	}
	switch r.fields.Raw["exportable"] {
	case true, "true":
		return true, nil
	case false, "false":
		return false, nil
	}
	return false, problem("exportable must be true or false")
}

func exportPrivate(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	if !k.Exportable || !k.hasPrimary() || !matches(k.Fingerprint, r.str("expected_fingerprint")) {
		return nil, problem("export requires prior opt-in and the current fingerprint")
	}
	pass, ok := r.fields.Raw["passphrase"].(string)
	if !ok || len(pass) < 16 || len(pass) > 4096 {
		return nil, problem("use a random passphrase of 16 to 4096 bytes")
	}
	e, err := r.resolve(pin{k.Name, k.Fingerprint}, true)
	if err != nil {
		return nil, err
	}
	password := []byte(pass)
	defer clear(password)
	protected, err := cert.ExportProtected(e, password)
	if err != nil {
		return nil, problem("cannot protect private certificate")
	}
	return data{"private_key": protected, "fingerprint": k.Fingerprint}, nil
}

// Refresh an offline primary's full protected subkey set. Copy private
// packets onto the verified public merge so prior revocations survive.
func refreshSubkeys(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	if k.Kind != "subkeys-only" || (k.State != "active" && k.State != "disabled" && k.State != "pending" && k.State != "distrusted") ||
		!r.has("revision") || r.num("revision") != k.Revision || !matches(k.Fingerprint, r.str("expected_fingerprint")) {
		return nil, problem("offline key, current revision and fingerprint required")
	}
	current, err := k.entity(false)
	if err != nil {
		return nil, err
	}
	incoming, err := r.parseImport("subkeys")
	if err != nil {
		return nil, err
	}
	raw, err := cert.Serialize(incoming, false)
	if err != nil {
		return nil, problem("invalid replacement certificate")
	}
	merged, err := cert.Update(current, raw)
	if err != nil || len(incoming.Subkeys) != len(merged.Subkeys) {
		return nil, problem("stale, incomplete or inconsistent replacement certificate")
	}
	merged.PrivateKey = incoming.PrivateKey
	for i := range merged.Subkeys {
		if !bytes.Equal(merged.Subkeys[i].PublicKey.Fingerprint, incoming.Subkeys[i].PublicKey.Fingerprint) {
			return nil, problem("subkey binding mismatch")
		}
		merged.Subkeys[i].PrivateKey = incoming.Subkeys[i].PrivateKey
	}
	if err = k.setEntity(merged); err != nil {
		return nil, err
	}
	if merged.Revoked(time.Now()) {
		k.State = "revoked"
	}
	if len(current.Subkeys) != len(merged.Subkeys) {
		k.advance("refresh-subkeys")
	}
	return k.metadataAfterSave(r)
}
