package backend

import (
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

type pin struct {
	Name        string
	Fingerprint string
}

func newRingID() string { return rand.Text() }

type ring struct {
	DefaultSigner                   pin
	Staged                          []string
	Changes                         []ringChange
	Recipients, Signers, Decryptors []pin
	Revision                        int
	ID                              string
}

type role struct {
	bound                     *ring // validated snapshot for this request only
	MinimumValidSignatures    int
	SigningKey, DecryptionKey pin
	Keyring, RingID           string
	Revision                  int
}

// checkedKey validates the public identity without parsing the private key.
func (r *request) checkedKey(p pin, private bool) (*key, *pgp.Entity, error) {
	if !validName.MatchString(p.Name) {
		return nil, nil, problem("invalid key name")
	}
	k, err := r.key(p.Name)
	if err != nil {
		return nil, nil, err
	}
	if p.Fingerprint == "" || k.Fingerprint != p.Fingerprint {
		return nil, nil, problem("key fingerprint changed; update the binding")
	}
	e, err := r.checkMember(k, private)
	return k, e, err
}

func (r *request) checkMember(k *key, private bool) (*pgp.Entity, error) {
	if k.State != "active" {
		return nil, problem("key is not active")
	}
	if private && !k.hasSecret() {
		return nil, problem("private key required")
	}
	e, err := k.entity(false)
	if err != nil {
		return nil, err
	}
	profile, err := cert.Profile(e)
	if err != nil || profile != k.Profile || r.strict() && !pq(profile) {
		return nil, problem("key profile does not meet policy")
	}
	if _, err = e.VerifyPrimaryKey(time.Now(), nil); err != nil {
		return nil, problem("invalid, expired, or revoked primary key")
	}
	return e, nil
}

func (r *request) resolve(p pin, secret bool) (*pgp.Entity, error) {
	k, e, err := r.checkedKey(p, secret)
	if err != nil || !secret {
		return e, err
	}
	return k.entity(true)
}

func (r *request) bind(name string, private bool) (pin, error) {
	if !validName.MatchString(name) {
		return pin{}, problem("invalid key name")
	}
	k, err := r.key(name)
	if err != nil {
		return pin{}, err
	}
	p := pin{name, k.Fingerprint}
	_, err = r.checkMember(k, private)
	return p, err
}

func (r *request) members(field string) ([]pin, error) {
	names := r.fields.Get(field).([]string)
	if len(names) > 32 {
		return nil, problem("at most 32 keys per usage")
	}
	pins := make([]pin, 0, len(names))
	seen := map[string]bool{}
	for _, name := range names {
		p, err := r.bind(name, field == "decryptors")
		if err != nil {
			return nil, err
		}
		if seen[p.Fingerprint] {
			return nil, problem("duplicate key for the same usage")
		}
		seen[p.Fingerprint] = true
		pins = append(pins, p)
	}
	return pins, nil
}

func (r *request) loadRing(name string) (*ring, error) {
	if !validName.MatchString(name) {
		return nil, problem("invalid keyring name")
	}
	var g ring
	ok, err := r.get("keyrings/"+name, &g)
	if err != nil {
		return nil, err
	}
	if !ok || g.ID == "" {
		return nil, problem("keyring not found")
	}
	return &g, nil
}

func (r *request) ring(name string) (*ring, error) {
	g, err := r.loadRing(name)
	if err != nil {
		return nil, err
	}
	if g.DefaultSigner.Name != "" {
		if _, _, err := r.checkedKey(g.DefaultSigner, true); err != nil {
			return nil, err
		}
	}
	seen := map[pin]bool{}
	// A key can serve more than one purpose. Validate it once per ring lookup.
	for _, members := range [][]pin{g.Decryptors, g.Recipients, g.Signers} {
		for _, p := range members {
			if seen[p] {
				continue
			}
			seen[p] = true
			if _, _, err := r.checkedKey(p, slices.Contains(g.Decryptors, p)); err != nil {
				return nil, err
			}
		}
	}
	return g, nil
}

func (r *request) role(name string) (*role, error) {
	if !validName.MatchString(name) {
		return nil, problem("invalid role name")
	}
	var v role
	ok, err := r.get("roles/"+name, &v)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, problem("role not found")
	}
	if v.Keyring != "" {
		g, err := r.ring(v.Keyring)
		if err != nil {
			return nil, err
		}
		v.bound = g
		if g.ID != v.RingID {
			return nil, problem("keyring changed; update the role")
		}
	}
	for _, p := range []pin{v.SigningKey, v.DecryptionKey} {
		if p.Name != "" {
			if _, _, err := r.checkedKey(p, true); err != nil {
				return nil, err
			}
		}
	}
	return &v, nil
}

func pinNames(pins []pin) []string {
	names := make([]string, len(pins))
	for i, p := range pins {
		names[i] = p.Name
	}
	return names
}

func ringEndpoint(r *request) (data, error) {
	path := "keyrings/" + r.name
	var g ring
	ok, err := r.get(path, &g)
	if err != nil {
		return nil, err
	}
	if r.op != read {
		if err = r.checkRevision(g.Revision); err != nil {
			return nil, err
		}
		if r.op == remove {
			return nil, r.store.Delete(r.ctx, path)
		}
		if g.Recipients, err = r.members("recipients"); err != nil {
			return nil, err
		}
		if g.Signers, err = r.members("signers"); err != nil {
			return nil, err
		}
		if g.Decryptors, err = r.members("decryptors"); err != nil {
			return nil, err
		}
		if len(g.Recipients)+len(g.Signers)+len(g.Decryptors) == 0 {
			return nil, problem("at least one keyring member required")
		}
		g.DefaultSigner = pin{}
		if name := r.str("default_signer"); name != "" {
			g.DefaultSigner, err = r.bind(name, true)
			if err != nil {
				return nil, err
			}
		}
		g.Staged = slices.DeleteFunc(g.Staged, func(name string) bool {
			for _, p := range g.unique() {
				if p.Name == name {
					return true
				}
			}
			return false
		})
		// Revisions can repeat after deletion. Bind roles to this exact write.
		g.ID = rand.Text()
		g.Revision++
		g.record("replace")
		if err = r.put(path, &g); err != nil {
			return nil, err
		}
	} else if !ok {
		return nil, problem("keyring not found")
	}
	fingerprints := map[string]string{}
	for _, members := range [][]pin{g.Recipients, g.Signers, g.Decryptors} {
		for _, p := range members {
			fingerprints[p.Name] = p.Fingerprint
		}
	}
	return data{
		"name": r.name, "revision": g.Revision,
		"recipients":     pinNames(g.Recipients),
		"signers":        pinNames(g.Signers),
		"decryptors":     pinNames(g.Decryptors),
		"default_signer": g.DefaultSigner.Name, "default_signer_fingerprint": g.DefaultSigner.Fingerprint,
		"staged": g.Staged, "require_verified_recipients": true, "reject_expired_keys": true,
		"fingerprints": fingerprints,
	}, nil
}

func roleEndpoint(r *request) (data, error) {
	path := "roles/" + r.name
	var v role
	ok, err := r.get(path, &v)
	if err != nil {
		return nil, err
	}
	if r.op != read {
		if err = r.checkRevision(v.Revision); err != nil {
			return nil, err
		}
		if r.op == remove {
			return nil, r.store.Delete(r.ctx, path)
		}
		minimum := r.num("minimum_valid_signatures")
		if r.has("minimum_valid_signatures") && (minimum < 1 || minimum > 32) {
			return nil, problem("invalid signature threshold")
		}
		v = role{MinimumValidSignatures: max(1, minimum), Revision: v.Revision + 1, Keyring: r.str("keyring")}
		if name := r.str("signing_key"); name != "" {
			if v.SigningKey, err = r.bind(name, true); err != nil {
				return nil, err
			}
		}
		if name := r.str("decryption_key"); name != "" {
			if v.DecryptionKey, err = r.bind(name, true); err != nil {
				return nil, err
			}
		}
		if v.Keyring != "" {
			g, err := r.ring(v.Keyring)
			if err != nil {
				return nil, err
			}
			if r.fields.Get("use_default_signer").(bool) {
				if g.DefaultSigner.Name == "" || v.SigningKey.Name != "" {
					return nil, problem("select a ring default or an explicit signing key")
				}
				v.SigningKey = g.DefaultSigner
			}
			if minimum > 1 && minimum > len(g.Signers) {
				return nil, problem("not enough pinned signers")
			}
			v.RingID = g.ID
		} else if r.fields.Get("use_default_signer").(bool) || (v.SigningKey.Name == "" && v.DecryptionKey.Name == "") {
			return nil, problem("at least one role binding required")
		}
		if err = r.put(path, &v); err != nil {
			return nil, err
		}
	} else if !ok {
		return nil, problem("role not found")
	}
	return data{
		"name": r.name, "revision": v.Revision,
		"signing_key": v.SigningKey.Name, "signing_fingerprint": v.SigningKey.Fingerprint,
		"decryption_key": v.DecryptionKey.Name, "decryption_fingerprint": v.DecryptionKey.Fingerprint,
		"keyring": v.Keyring, "minimum_valid_signatures": max(1, v.MinimumValidSignatures),
	}, nil
}

// Keep one public certificate per fingerprint, independent of usage order.
func (g *ring) unique() []pin {
	seen := map[string]bool{}
	var all []pin
	for _, members := range [][]pin{g.Recipients, g.Signers, g.Decryptors} {
		for _, p := range members {
			if !seen[p.Fingerprint] {
				all = append(all, p)
				seen[p.Fingerprint] = true
			}
		}
	}
	slices.SortFunc(all, func(a, b pin) int { return strings.Compare(a.Fingerprint, b.Fingerprint) })
	return all
}

func ringExport(r *request) (data, error) {
	g, err := r.ring(r.name)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	w, err := armor.EncodeWithChecksumOption(&out, pgp.PublicKeyType, nil, false)
	if err != nil {
		return nil, err
	}
	var fingerprints []string
	total := 0
	for _, p := range g.unique() {
		k, err := r.key(p.Name)
		if err != nil {
			return nil, err
		}
		pub, err := k.bytes(false)
		if err != nil {
			return nil, err
		}
		total += len(pub)
		if total > 8<<20 {
			return nil, problem("public keyring exceeds export limit")
		}
		// Stored public bytes preserve identity order across repeated exports.
		if _, err = w.Write(pub); err != nil {
			return nil, err
		}
		fingerprints = append(fingerprints, p.Fingerprint)
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return data{"public_key": out.String(), "fingerprints": fingerprints, "revision": g.Revision}, nil
}

func ringStatus(r *request) (data, error) {
	g, err := r.loadRing(r.name)
	if err != nil {
		return nil, err
	}
	var members []data
	allPQ, current := true, true
	for _, p := range g.unique() {
		k, err := r.findKey(p.Name)
		if err != nil {
			return nil, err
		}
		bound := k != nil && k.Fingerprint == p.Fingerprint
		item := data{"name": p.Name, "fingerprint": p.Fingerprint, "current": bound}
		if bound {
			item["profile"], item["state"], item["pqc"] = k.Profile, k.State, pq(k.Profile)
		}
		current = current && bound
		allPQ = allPQ && bound && pq(k.Profile)
		members = append(members, item)
	}
	return data{"name": r.name, "revision": g.Revision, "pqc": allPQ, "current": current, "members": members, "pqc_mode": r.config.Mode}, nil
}

// Modify exactly one binding. Never refresh other fingerprints as a side
// effect, even if their primary keys have since been replaced.
func ringMember(r *request) (data, error) {
	g, err := r.loadRing(r.name)
	if err != nil {
		return nil, err
	}
	if err = r.checkRevision(g.Revision); err != nil {
		return nil, err
	}
	name := r.str("member")
	groups := map[string]*[]pin{"encrypt": &g.Recipients, "verify": &g.Signers, "decrypt": &g.Decryptors}
	found := slices.Contains(g.Staged, name)
	g.Staged = slices.DeleteFunc(g.Staged, func(v string) bool { return v == name })
	if r.op == remove && g.DefaultSigner.Name == name {
		g.DefaultSigner = pin{}
		found = true
	}
	for _, members := range groups {
		old := len(*members)
		*members = slices.DeleteFunc(*members, func(p pin) bool { return p.Name == name })
		found = found || len(*members) != old
	}
	if r.op == write {
		usages := r.fields.Get("usage").([]string)
		if len(usages) == 0 || len(usages) > 3 {
			return nil, problem("usage must contain encrypt, verify or decrypt")
		}
		p, err := r.bind(name, slices.Contains(usages, "decrypt"))
		if err != nil {
			return nil, err
		}
		for _, usage := range usages {
			members := groups[usage]
			if members == nil || len(*members) >= 32 {
				return nil, problem("invalid usage or member limit exceeded")
			}
			if slices.ContainsFunc(*members, func(v pin) bool { return v.Fingerprint == p.Fingerprint }) {
				return nil, problem("duplicate fingerprint or usage")
			}
			*members = append(*members, p)
		}
	} else if !found {
		return nil, problem("keyring member not found")
	}
	if len(g.Recipients)+len(g.Signers)+len(g.Decryptors) == 0 {
		return nil, problem("delete the keyring to remove its final member")
	}
	g.ID = rand.Text()
	g.Revision++
	g.record("member-" + string(r.op))
	if err = r.put("keyrings/"+r.name, g); err != nil {
		return nil, err
	}
	return data{"revision": g.Revision, "member": name}, nil
}

// Search is for discovery only. Results cannot stand in for a pinned identity.
func ringSearch(r *request) (data, error) {
	query := strings.ToLower(strings.TrimSpace(r.str("query")))
	if query == "" || len(query) > 512 {
		return nil, problem("invalid query")
	}
	g, err := r.ring(r.name)
	if err != nil {
		return nil, err
	}
	result := []data{}
	for _, p := range g.unique() {
		e, err := r.resolve(p, false)
		if err != nil {
			return nil, err
		}
		ids := identityNames(e)
		fields := []string{p.Name, p.Fingerprint, e.PrimaryKey.KeyIdString()}
		fields = append(fields, ids...)
		for _, sub := range e.Subkeys {
			fields = append(fields, fmt.Sprintf("%X", sub.PublicKey.Fingerprint), sub.PublicKey.KeyIdString())
		}
		if slices.ContainsFunc(fields, func(v string) bool { return strings.Contains(strings.ToLower(v), query) }) {
			result = append(result, data{"name": p.Name, "fingerprint": p.Fingerprint, "identities": ids})
		}
	}
	return data{"matches": result}, nil
}
