package backend

import (
	"crypto/fips140"
	"errors"
	"fmt"
	"strings"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

const (
	schema         = 2
	maxRecord      = 448 << 10
	maxCertificate = 256 << 10
)

type config struct {
	policy
	Mode     string `json:"pqc_mode"`
	Revision int    `json:"revision"`
}

func (r *request) get(path string, dst any) (bool, error) {
	entry, err := r.store.Get(r.ctx, path)
	if err != nil || entry == nil {
		return false, err
	}
	if err := entry.DecodeJSON(dst); err != nil {
		return false, errors.New("unreadable PGP storage entry")
	}
	return true, nil
}

func (r *request) put(path string, v any) error {
	entry, err := logical.StorageEntryJSON(path, v)
	if err != nil {
		return errors.New("cannot serialize PGP record")
	}
	if len(entry.Value) > maxRecord {
		return problem("storage limit reached; rotate the primary key")
	}
	return r.store.Put(r.ctx, entry)
}
func (r *request) readConfig() error {
	r.config.Mode = "required"
	if _, err := r.get("config/engine", &r.config); err != nil {
		return err
	}
	r.config.defaults()
	if !r.config.valid() {
		return errors.New("invalid stored PGP policy")
	}
	return nil
}
func validMode(m string) bool   { return m == "required" || m == "preferred" || m == "permissive" }
func (r *request) strict() bool { return r.config.Mode == "required" }
func (r *request) checkRevision(rev int) error {
	if r.has("revision") && r.num("revision") != rev {
		return problem("revision conflict")
	}
	return nil
}
func settings(r *request) (data, error) {
	if r.op == write {
		if err := r.checkRevision(r.config.Revision); err != nil {
			return nil, err
		}
		mode := r.str("pqc_mode")
		if !validMode(mode) {
			return nil, problem("pqc_mode must be required, preferred, or permissive")
		}
		r.config.Mode = mode
		if mode == "required" {
			r.config.Passphrase = false
		}
		r.config.Revision++
		if err := r.put("config/engine", r.config); err != nil {
			return nil, err
		}
	}
	return data{"pqc_mode": r.config.Mode, "revision": r.config.Revision}, nil
}
func health(r *request) (data, error) {
	return data{"version": Version, "schema": schema, "pqc_mode": r.config.Mode,
		"go_fips_enabled": fips140.Enabled(), "go_crypto_module": fips140.Version(),
		"plugin_fips_validated": false}, nil
}
func capabilities(r *request) (data, error) {
	out := r.config.view()
	out["profiles"] = []string{"pqc-hybrid", "pqc-high", "gnupg", "legacy-rsa"}
	out["private_export"], out["private_export_policy"] = true, "opt-in-protected"
	out["max_record_bytes"], out["max_batch_items"] = maxRecord, 32
	return out, nil
}

type version struct {
	Generation  int    `json:"generation"`
	Fingerprint string `json:"fingerprint"`
	Profile     string `json:"profile"`
	Created     int64  `json:"created"`
	Action      string `json:"action"`
}

// Commit a certificate and its management state in one barrier-protected
// record. A subkey rotation retains the historical subkeys in the entity.
type key struct {
	decodedPublic           *pgp.Entity
	source                  *request
	loadedFP                string
	PublicBlob, PrivateBlob blob

	Schema                                                         int
	SubkeyLifetime, RenewBefore                                    int64
	RotateSigningSubkeys, RotateEncryptionSubkeys, RotationEnabled *bool
	Exportable                                                     bool `json:",omitempty"`
	Name, Kind, State, Profile, Fingerprint                        string
	Revision, Generation                                           int
	Created, Expires, RotationPeriod, NextRotation                 int64
	History                                                        []version
	Public, Secret                                                 []byte
}

func fingerprint(e *pgp.Entity) string { return fmt.Sprintf("%X", e.PrimaryKey.Fingerprint) }
func pq(profile string) bool           { return profile == "pqc-hybrid" || profile == "pqc-high" }
func (k *key) metadata() data {
	return data{
		"name": k.Name, "type": k.Kind, "profile": k.Profile, "state": k.State,
		"fingerprint": k.Fingerprint, "generation": k.Generation, "revision": k.Revision,
		"created": k.Created, "expires": k.Expires, "expired": k.Expires != 0 && time.Now().Unix() > k.Expires,
		"rotation_enabled": k.rotationEnabled(), "subkey_lifetime": k.SubkeyLifetime, "renew_before": k.RenewBefore,
		"rotate_signing_subkeys": k.rotateSigning(), "rotate_encryption_subkeys": k.rotateEncryption(),
		"rotation_period": k.RotationPeriod, "next_rotation": k.NextRotation,
		"exportable": k.Exportable, "pqc": pq(k.Profile),
	}
}
func (k *key) entity(secret bool) (*pgp.Entity, error) {
	if !secret && k.decodedPublic != nil {
		return k.decodedPublic, nil
	}
	raw, err := k.bytes(secret)
	if err != nil {
		return nil, err
	}
	if !secret && k.poolable() {
		if e := k.source.pool.take(k.PublicBlob, k.source.cryptoSecond); e != nil {
			if fingerprint(e) != k.Fingerprint {
				return nil, errors.New("invalid stored certificate")
			}
			k.decodedPublic = e
			return e, nil
		}
	}
	e, err := cert.Load(raw)
	if err != nil || fingerprint(e) != k.Fingerprint || (e.PrivateKey != nil) != secret {
		return nil, errors.New("invalid stored certificate")
	}
	if !secret {
		k.decodedPublic = e
	}
	return e, nil
}
func (r *request) findKey(name string) (*key, error) {
	var k key
	ok, err := r.get("keys/"+name, &k)
	if err != nil || !ok {
		return nil, err
	}
	if k.Name != name || (k.Schema != schema && k.Schema != 1) || k.Generation != len(k.History) || k.Generation < 1 {
		return nil, errors.New("invalid key record")
	}
	k.source, k.loadedFP = r, k.Fingerprint
	return &k, nil
}
func (r *request) key(name string) (*key, error) {
	if v := r.records[name]; v != nil {
		return v, nil
	}
	k, err := r.findKey(name)
	if err == nil && r.records != nil && k != nil {
		r.records[name] = k
	}
	if err == nil && k == nil {
		return nil, problem("key not found")
	}
	return k, err
}
func (r *request) save(k *key) error {
	k.Revision++
	return r.commitKey(k)
}
func (k *key) setEntity(e *pgp.Entity) error {
	pub, err := cert.Serialize(e, false)
	if err != nil || len(pub) > maxCertificate {
		return problem("public certificate cannot be stored")
	}
	var secret []byte
	if e.PrivateKey != nil {
		secret, err = cert.Serialize(e, true)
		if err != nil || len(secret) > maxCertificate {
			return problem("private certificate cannot be stored")
		}
	}
	k.decodedPublic = nil
	k.Public, k.Secret = pub, secret
	k.Fingerprint = fingerprint(e)
	k.Created = e.PrimaryKey.CreationTime.Unix()
	k.Expires = 0
	if sig, err := e.PrimarySelfSignature(time.Time{}, nil); err == nil && sig.KeyLifetimeSecs != nil && *sig.KeyLifetimeSecs != 0 {
		k.Expires = k.Created + int64(*sig.KeyLifetimeSecs)
	}
	return nil
}
func (k *key) advance(action string) {
	now := time.Now().Unix()
	k.Generation++
	k.History = append(k.History, version{k.Generation, k.Fingerprint, k.Profile, now, action})
	k.NextRotation = 0
	if k.RotationPeriod > 0 {
		k.NextRotation = now + k.RotationPeriod
	}
}
func (r *request) generation() (current, selected *key, err error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, nil, err
	}
	g := r.num("generation")
	if g == 0 {
		g = k.Generation
	}
	if g < 1 || g > k.Generation {
		return nil, nil, problem("unknown key generation")
	}
	fp := k.History[g-1].Fingerprint
	if fp == k.Fingerprint {
		return k, k, nil
	}
	var old key
	ok, err := r.get("history/"+k.Name+"/"+fp, &old)
	if err != nil {
		return nil, nil, err
	}
	if !ok || (old.Schema != schema && old.Schema != 1) || old.Name != k.Name || old.Fingerprint != fp {
		return nil, nil, problem("historical certificate unavailable")
	}
	old.source, old.loadedFP = r, old.Fingerprint
	return k, &old, nil
}
func versions(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	available := map[string]bool{k.Fingerprint: k.hasSecret()}
	for _, v := range k.History {
		if _, seen := available[v.Fingerprint]; seen {
			continue
		}
		var old key
		ok, err := r.get("history/"+k.Name+"/"+v.Fingerprint, &old)
		if err != nil {
			return nil, err
		}
		available[v.Fingerprint] = ok && old.Name == k.Name && old.Fingerprint == v.Fingerprint && old.hasSecret()
	}
	return data{"versions": k.History, "private_material_present": available}, nil
}
func inventory(r *request) (data, error) {
	names, next, err := r.page(false)
	if err != nil {
		return nil, err
	}
	items, err := r.inventoryItems(names)
	if err != nil {
		return nil, err
	}
	return data{"keys": items, "next": next, "pqc_mode": r.config.Mode}, nil
}
func keyStatus(r *request) (data, error) {
	k, err := r.key(r.name)
	if err != nil {
		return nil, err
	}
	out := r.keyView(k)
	entry, err := logical.StorageEntryJSON("keys/"+r.name, k)
	if err != nil {
		return nil, err
	}
	out["record_bytes"] = len(entry.Value)
	out["record_limit_bytes"] = maxRecord
	out["certificate_limit_bytes"] = maxCertificate
	out["public_bytes"] = max(len(k.Public), k.PublicBlob.Size)
	out["private_bytes"] = max(len(k.Secret), k.PrivateBlob.Size)
	out["rotation_overdue"] = k.NextRotation != 0 && k.NextRotation <= time.Now().Unix()
	out["policy_allows_profile"] = !r.config.recoveryOnly(k.Profile) && (pq(k.Profile) || !r.strict())
	out["near_storage_limit"] = len(entry.Value) > maxRecord*8/10 || max(len(k.Secret), k.PrivateBlob.Size) > maxCertificate*8/10 || max(len(k.Public), k.PublicBlob.Size) > maxCertificate*8/10
	return out, nil
}
func matches(fingerprint, expected string) bool {
	return expected != "" && strings.EqualFold(fingerprint, strings.TrimSpace(expected))
}
