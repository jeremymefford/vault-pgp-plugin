package backend

import (
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func TestPoolByteBudget(t *testing.T) {
	// Retry only if the clock rolled over while checking the one-second pool.
	for range 3 {
		sec := time.Now().Unix()
		p := &publicPool{}
		ref := blob{Digest: "same", Size: maxCertificate}
		p.take(ref, sec)
		limit := maxPooledBytes / maxCertificate
		for range limit + 1 {
			r := &request{pool: p, cryptoSecond: sec, records: map[string]*key{}}
			r.records["hot"] = &key{source: r, PublicBlob: ref, decodedPublic: &pgp.Entity{}}
			r.releasePublic()
		}
		objects, size := p.count, p.bytes
		got := p.take(ref, sec)
		stale := p.take(ref, sec-1)
		if time.Now().Unix() != sec {
			continue
		}
		if objects != limit || size != maxPooledBytes || got == nil || stale != nil ||
			p.count != limit-1 || p.bytes != maxPooledBytes-maxCertificate {
			t.Fatal("public pool did not enforce serialized capacity or exclusive checkout")
		}
		p.second = sec - 1
		if p.take(ref, sec) != nil || p.bytes != 0 || p.count != 0 || len(p.entries) != 0 {
			if time.Now().Unix() != sec {
				continue
			}
			t.Fatal("pool survived time boundary")
		}
		return
	}
	t.Fatal("unable to test pool inside a clock second")
}

func TestRotatedPublicPool(t *testing.T) {
	b, s := setup(t)
	call(t, b, s, write, "keys/test", data{"profile": "pqc-hybrid"})
	for range 4 {
		call(t, b, s, write, "keys/test/rotate", nil)
	}
	p := &publicPool{}
	r := &request{pool: p, ctx: t.Context(), store: s, records: map[string]*key{}}
	k, err := r.key("test")
	if err != nil {
		t.Fatal(err)
	}
	ref := k.PublicBlob
	if ref.Size <= 64<<10 {
		t.Fatal("fixture is too small")
	}
	for range 3 {
		r.cryptoSecond = time.Now().Unix()
		original, err := k.entity(false)
		if err != nil {
			t.Fatal(err)
		}
		r.releasePublic()
		borrowed, err := k.entity(false)
		if err != nil {
			t.Fatal(err)
		}
		r.releasePublic()
		k.decodedPublic = nil
		if r.cryptoSecond != time.Now().Unix() {
			continue
		}
		if original != borrowed || p.count != 1 || p.bytes != ref.Size {
			t.Fatal("rotated certificate was not reused")
		}
		entry, err := s.Get(t.Context(), "public/test/"+ref.Digest)
		if err != nil {
			t.Fatal(err)
		}
		entry.Value[len(entry.Value)-1] ^= 1
		if err := s.Put(t.Context(), entry); err != nil {
			t.Fatal(err)
		}
		if _, err := k.entity(false); err == nil || p.count != 1 {
			t.Fatal("pool hit bypassed blob validation")
		}
		return
	}
	t.Fatal("unable to test reuse inside a clock second")
}
