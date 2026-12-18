package backend

import (
	"bytes"
	"encoding/base64"
	"slices"
	"time"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

// stageBundle runs under the mount's write lock. Preflight every certificate
// before writing. Vault storage has no multi-record commit, so identical
// retries must be able to resume after an interrupted sequence of writes.
func stageBundle(r *request) (data, error) {
	return stageInto(r, nil)
}
func stageInto(r *request, ring *ring) (data, error) {
	payload, err := r.payload("public_key", 12<<20)
	if err != nil {
		return nil, err
	}
	var raw []byte
	armored := false
	switch r.str("format") {
	case "", "armor":
		armored = true
		raw = []byte(payload)
	case "binary":
		raw, err = base64.StdEncoding.Strict().DecodeString(payload)
		if err != nil {
			return nil, problem("invalid base64 public keyring")
		}
	default:
		return nil, problem("format must be armor or binary")
	}
	entries, err := cert.ParseBundle(raw, armored)
	if err != nil {
		return nil, problem("expected one keyring containing 1 to 50 distinct supported public certificates")
	}
	if len(entries) > r.config.Bulk {
		return nil, problem("too many certificates for this mount")
	}
	records := make([]*key, 0, len(entries))
	names := make([]string, 0, len(entries))
	var create []*key
	now := time.Now()
	for _, entry := range entries {
		if len(entry.Binary) > r.config.Certificate {
			return nil, problem("public certificate cannot be stored")
		}
		e := entry.Entity
		profile, err := cert.Profile(e)
		if err != nil {
			return nil, problem("unsupported certificate")
		}
		name := fingerprint(e)
		state := "pending"
		if e.Revoked(now) {
			state = "revoked"
		}
		k, err := r.findKey(name)
		if err != nil {
			return nil, err
		}
		if k != nil {
			pub, err := k.bytes(false)
			if err != nil {
				return nil, err
			}
			if k.Kind != "public" || k.State != state || k.Profile != profile || k.Fingerprint != name || k.hasSecret() || !bytes.Equal(pub, entry.Binary) {
				return nil, problem("keyring import conflicts with an existing key")
			}
		} else {
			k = &key{Schema: schema, Name: name, Kind: "public", Profile: profile, State: state}
			if err = k.setEntity(e); err != nil {
				return nil, err
			}
			k.Public = entry.Binary
			k.advance("import")
			create = append(create, k)
		}
		records = append(records, k)
		names = append(names, name)
	}
	if ring != nil {
		pending := slices.Clone(ring.Staged)
		for _, fp := range names {
			if !slices.Contains(pending, fp) {
				pending = append(pending, fp)
			}
		}
		if len(pending) > 50 {
			return nil, problem("ring staging limit reached")
		}
		ring.Staged = pending
	}
	for _, k := range create {
		if err = r.save(k); err != nil {
			return nil, err
		}
	}
	items := make([]data, 0, len(records))
	for _, k := range records {
		items = append(items, k.metadata())
	}
	return data{"fingerprints": names, "keys": items, "created": len(create), "unchanged": len(records) - len(create)}, nil
}
