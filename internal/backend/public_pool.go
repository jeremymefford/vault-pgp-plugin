package backend

import (
	"sync"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// Parsed public certificates are expensive, especially for composite rings.
// The provider mutates signature verification fields, so a borrowed instance
// belongs to exactly one request. Never pool private, inline or edited keys.
// We still read and authenticate the blob before checkout. Membership, trust,
// revision, current time and policy are evaluated on every request.
type publicPool struct {
	mu      sync.Mutex
	second  int64
	entries map[string][]*pgp.Entity
	count   int
	bytes   int
}

// Keep the original worst-case serialized budget. A rotated composite
// certificate can grow beyond 64 KiB. Charge by size across the mount.
// This bounds input bytes represented by idle objects, not Go heap usage.
const maxPooledPublic = 128
const maxPooledBytes = maxPooledPublic * (64 << 10)

func (p *publicPool) take(ref blob, second int64) *pgp.Entity {
	p.mu.Lock()
	defer p.mu.Unlock()
	// Signature times have second precision. Do not carry provider memoized
	// signature checks across time boundaries, including clock corrections.
	if second != time.Now().Unix() {
		return nil
	}
	if p.second != second {
		p.second = second
		p.entries = make(map[string][]*pgp.Entity)
		p.count, p.bytes = 0, 0
	}
	digest := ref.Digest
	list := p.entries[digest]
	if len(list) == 0 {
		return nil
	}
	last := len(list) - 1
	e := list[last]
	list[last] = nil
	if last == 0 {
		delete(p.entries, digest)
	} else {
		p.entries[digest] = list[:last]
	}
	p.count--
	// The authenticated SHA-256 digest fixes the serialized length.
	p.bytes -= ref.Size
	return e
}

func (k *key) poolable() bool {
	return k.source != nil && k.source.pool != nil && k.source.cryptoSecond != 0 && len(k.Public) == 0 && k.PublicBlob.Size > 0 && k.PublicBlob.Size <= maxCertificate
}

// Only called after successful payload operations. The pool never receives a
// key manifest, a request or a storage reference.
func (r *request) releasePublic() {
	if r.pool == nil || r.cryptoSecond == 0 || r.cryptoSecond != time.Now().Unix() {
		return
	}
	p := r.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.second != r.cryptoSecond || r.cryptoSecond != time.Now().Unix() {
		return
	}
	for _, k := range r.records {
		if p.count >= maxPooledPublic {
			return
		}
		if k == nil || !k.poolable() || k.PublicBlob.Size > maxPooledBytes-p.bytes ||
			k.decodedPublic == nil || k.decodedPublic.PrivateKey != nil {
			continue
		}
		e := k.decodedPublic
		private := false
		for i := range e.Subkeys {
			if e.Subkeys[i].PrivateKey != nil {
				private = true
				break
			}
		}
		if private {
			continue
		}
		k.decodedPublic = nil
		digest := k.PublicBlob.Digest
		p.entries[digest] = append(p.entries[digest], e)
		p.count++
		p.bytes += k.PublicBlob.Size
	}
}
