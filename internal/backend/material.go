package backend

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/vault/sdk/logical"
)

// A v2 key is a small manifest. Public operations never read its private
// blob. Each content digest identifies immutable bytes under ONE key name.
type blob struct {
	Digest string
	Size   int
}

func (k *key) hasSecret() bool { return k.PrivateBlob.Size > 0 || len(k.Secret) > 0 }
func (k *key) dropSecret()     { clear(k.Secret); k.Secret = nil; k.PrivateBlob = blob{} }
func (k *key) bytes(secret bool) ([]byte, error) {
	inline, ref, prefix := k.Public, k.PublicBlob, "public/"
	if secret {
		inline, ref, prefix = k.Secret, k.PrivateBlob, "private/"
	}
	if len(inline) > 0 {
		return inline, nil
	}
	if ref.Size == 0 {
		return nil, problem("key does not have the requested material")
	}
	if !validName.MatchString(ref.Digest) || len(ref.Digest) != 64 || ref.Size > maxCertificate || k.source == nil {
		return nil, errors.New("invalid material reference")
	}
	e, err := k.source.store.Get(k.source.ctx, prefix+k.Name+"/"+ref.Digest)
	if err != nil {
		return nil, err
	}
	if e == nil || len(e.Value) != ref.Size || fmt.Sprintf("%x", sha256.Sum256(e.Value)) != ref.Digest {
		return nil, errors.New("unavailable OpenPGP key material")
	}
	return e.Value, nil
}
func (r *request) stageBlob(prefix string, raw []byte, ref *blob) error {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > maxCertificate {
		return problem("key material exceeds size limit")
	}
	next := blob{fmt.Sprintf("%x", sha256.Sum256(raw)), len(raw)}
	if next == *ref {
		return nil
	}
	if err := r.store.Put(r.ctx, &logical.StorageEntry{Key: prefix + next.Digest, Value: raw}); err != nil {
		return err
	}
	*ref = next
	return nil
}

// Each stage writes a distinct, immutable location. Let the Raft leader batch
// independent RPCs, but wait for every writer (even after a failure) before
// publishing the manifest or releasing the key lock. No worker touches a
// manifest or the request-local cache. Keep metadata-only changes synchronous.
func stageAll(steps []func() error) error {
	if len(steps) == 0 {
		return nil
	}
	if len(steps) == 1 {
		return steps[0]()
	}
	var wg sync.WaitGroup
	errs := make([]error, len(steps))
	for i, fn := range steps {
		wg.Go(func() {
			defer func() {
				if recover() != nil {
					errs[i] = errors.New("material staging failed")
				}
			}()
			errs[i] = fn()
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (r *request) commitKey(k *key) error {
	k.source = r
	k.Schema = schema
	oldPub, oldSecret := k.PublicBlob, k.PrivateBlob
	pub, secret := oldPub, oldSecret
	var steps []func() error
	if len(k.Public) > 0 {
		steps = append(steps, func() error { return r.stageBlob("public/"+k.Name+"/", k.Public, &pub) })
	} else if pub.Size == 0 {
		return errors.New("missing public material")
	}
	if len(k.Secret) > 0 {
		steps = append(steps, func() error { return r.stageBlob("private/"+k.Name+"/", k.Secret, &secret) })
	}
	// Index hints can precede the commit. Lookup always rechecks the manifest.
	if k.Revision == 1 || k.loadedFP != k.Fingerprint || oldPub.Size == 0 {
		steps = append(steps, func() error { return r.indexKey(k) })
	}
	if err := stageAll(steps); err != nil {
		return err
	}
	k.PublicBlob, k.PrivateBlob = pub, secret
	stored := *k
	stored.Public, stored.Secret = nil, nil
	if err := r.put("keys/"+k.Name, &stored); err != nil {
		return err
	}
	// On primary replacement the history manifest still points at both old
	// blobs. On same-primary changes the new entity includes all prior subkeys.
	if k.loadedFP == k.Fingerprint {
		for _, v := range []struct {
			prefix        string
			before, after blob
		}{{"public/", oldPub, k.PublicBlob}, {"private/", oldSecret, k.PrivateBlob}} {
			if v.before.Size > 0 && v.before != v.after {
				// The manifest commit is authoritative. Maintenance retries interrupted GC.
				_ = r.store.Delete(r.ctx, v.prefix+k.Name+"/"+v.before.Digest)
			}
		}
	}
	k.loadedFP = k.Fingerprint
	if k.State == "destroyed" {
		return r.collect(k.Name)
	}
	return nil
}

func (r *request) indexKey(k *key) error {
	return r.store.Put(r.ctx, &logical.StorageEntry{Key: "indexes/fingerprints/" + k.Fingerprint + "/" + k.Name, Value: []byte{1}})
}
func fingerprintLookup(r *request) (data, error) {
	fp := strings.ToUpper(r.str("fingerprint"))
	if !fullFingerprint.MatchString(fp) {
		return nil, problem("full primary fingerprint required")
	}
	names, err := r.store.List(r.ctx, "indexes/fingerprints/"+fp+"/")
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	matches := []data{}
	for _, name := range names {
		k, err := r.findKey(name)
		if err != nil {
			return nil, err
		}
		if k != nil && k.Fingerprint == fp {
			matches = append(matches, r.keyView(k))
		}
	}
	return data{"matches": matches}, nil
}

// Collect only after reading the authoritative key and every referenced
// historical primary successfully. Never use the secondary index for GC.
func (r *request) collect(name string) error {
	k, err := r.findKey(name)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	if k != nil {
		keep[k.PrivateBlob.Digest] = true
		keep[k.PublicBlob.Digest] = true
	}
	names, err := r.store.List(r.ctx, "history/"+name+"/")
	if err != nil {
		return err
	}
	for _, fp := range names {
		path := "history/" + name + "/" + fp
		if k == nil || fp == k.Fingerprint || k.State == "destroyed" || !slices.ContainsFunc(k.History, func(v version) bool { return v.Fingerprint == fp }) {
			if err := r.store.Delete(r.ctx, path); err != nil {
				return err
			}
			continue
		}
		var old key
		ok, err := r.get(path, &old)
		if err != nil {
			return err
		}
		if !ok || old.Name != name || old.Fingerprint != fp || (old.Schema != schema && old.Schema != 1) {
			return errors.New("invalid historical manifest")
		}
		if old.Schema == 1 {
			if err = r.stageBlob("public/"+name+"/", old.Public, &old.PublicBlob); err != nil {
				return err
			}
			if err = r.stageBlob("private/"+name+"/", old.Secret, &old.PrivateBlob); err != nil {
				return err
			}
			old.Schema = schema
			old.Public, old.Secret = nil, nil
			if err = r.put(path, &old); err != nil {
				return err
			}
		}
		keep[old.PrivateBlob.Digest] = true
		keep[old.PublicBlob.Digest] = true
	}
	for _, prefix := range []string{"public/", "private/"} {
		dir := prefix + name + "/"
		ids, err := r.store.List(r.ctx, dir)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if !keep[id] {
				if err = r.store.Delete(r.ctx, dir+id); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (r *request) page(maintenance bool) ([]string, string, error) {
	names, err := r.store.List(r.ctx, "keys/")
	if err != nil {
		return nil, "", err
	}
	if maintenance {
		for _, p := range []string{"public/", "private/", "history/"} {
			dirs, err := r.store.List(r.ctx, p)
			if err != nil {
				return nil, "", err
			}
			for _, d := range dirs {
				names = append(names, strings.TrimSuffix(d, "/"))
			}
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	after := r.str("after")
	if after != "" && !validName.MatchString(after) {
		return nil, "", problem("invalid cursor")
	}
	start, _ := slices.BinarySearch(names, after)
	if start < len(names) && names[start] == after {
		start++
	}
	names = names[start:]
	n := r.num("limit")
	if !r.has("limit") {
		n = 100
		if !maintenance {
			n = 1000
		}
	}
	if n < 1 || n > 1000 || maintenance && n > 100 {
		return nil, "", problem("invalid page size")
	}
	if len(names) > n {
		return names[:n], names[n-1], nil
	}
	return names, "", nil
}

func rebuild(r *request) (data, error) {
	names, after, err := r.page(true)
	if err != nil {
		return nil, err
	}
	migrated := 0
	for _, name := range names {
		if !validName.MatchString(name) {
			return nil, errors.New("invalid stored key name")
		}
		k, err := r.findKey(name)
		if err != nil {
			return nil, err
		}
		if k != nil {
			if k.Schema == 1 {
				if err = r.commitKey(k); err != nil {
					return nil, err
				}
				migrated++
			} else if err = r.indexKey(k); err != nil {
				return nil, err
			}
		}
		if err = r.collect(name); err != nil {
			return nil, err
		}
	}
	return data{"processed": len(names), "migrated": migrated, "next": after, "schema": schema}, nil
}
