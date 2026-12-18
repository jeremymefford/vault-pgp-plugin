package backend

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

type countedStorage struct {
	logical.Storage
	reads atomic.Int64
}

func (s *countedStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	s.reads.Add(1)
	return s.Storage.Get(ctx, key)
}

func BenchmarkRequest(b *testing.B) {
	conf := logical.TestBackendConfig()
	s := &countedStorage{Storage: &logical.InmemStorage{}}
	conf.StorageView = s
	backend, err := Factory(b.Context(), conf)
	if err != nil {
		b.Fatal(err)
	}
	do := func(t testing.TB, path string, body data) data {
		resp, err := backend.HandleRequest(t.Context(), &logical.Request{Storage: s, Operation: write, Path: path, Data: body})
		if err != nil || resp == nil || resp.IsError() {
			t.Fatalf("%s failed: %v", path, err)
		}
		return resp.Data
	}
	keys := []string{}
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("k%d", i)
		keys = append(keys, name)
		do(b, "keys/"+name, nil)
	}
	do(b, "keyrings/multi", data{"recipients": keys})
	do(b, "keyrings/team", data{"recipients": "k0", "signers": "k0", "decryptors": "k0"})
	do(b, "roles/ops", data{"keyring": "team", "signing_key": "k0", "decryption_key": "k0"})
	enc := data{"plaintext": sample, "format": "binary"}
	ct := do(b, "sign-encrypt/ops", enc)["ciphertext"]
	for _, task := range []struct {
		name string
		body data
	}{
		{"encrypt/k0", enc}, {"sign-encrypt/ops", enc}, {"decrypt-verify/ops", data{"ciphertext": ct, "format": "binary"}}, {"encrypt-keyring/multi", enc},
	} {
		b.Run(task.name, func(b *testing.B) {
			before := s.reads.Load()
			b.ReportAllocs()
			for b.Loop() {
				do(b, task.name, task.body)
			}
			b.ReportMetric(float64(s.reads.Load()-before)/float64(b.N), "gets/op")
		})
	}
}

// A failed stage must suppress the manifest, including when other writes
// have already finished. The name and fingerprint must be reusable.
func TestStageFailure(t *testing.T) {
	for _, prefix := range []string{"private/", "public/", "indexes/"} {
		t.Run(prefix, func(t *testing.T) {
			b, s := setup(t)
			store := &rejectStage{Storage: s, prefix: prefix}
			_, err := b.HandleRequest(t.Context(), &logical.Request{Storage: store, Operation: write, Path: "keys/test"})
			if err == nil || store.published.Load() {
				t.Fatal("partial publication")
			}
			if call(t, b, s, read, "keys/test", nil) != nil {
				t.Fatal("failed creation visible")
			}
			call(t, b, s, write, "maintenance/rebuild", nil)
			for _, path := range []string{"private/test/", "public/test/"} {
				keys, err := s.List(t.Context(), path)
				if err != nil || len(keys) != 0 {
					t.Fatal("staged material remains")
				}
			}
			call(t, b, s, write, "keys/test", nil)
		})
	}
}

type rejectStage struct {
	logical.Storage
	prefix    string
	published atomic.Bool
}

func (s *rejectStage) Put(ctx context.Context, e *logical.StorageEntry) error {
	if strings.HasPrefix(e.Key, "keys/") {
		s.published.Store(true)
	}
	if strings.HasPrefix(e.Key, s.prefix) {
		return errors.New("stage failed")
	}
	return s.Storage.Put(ctx, e)
}

func TestPoolAndInventoryConcurrency(t *testing.T) {
	b, s := setup(t)
	names := make([]string, 64)
	for i := range names {
		names[i] = fmt.Sprintf("key%03d", i)
		call(t, b, s, write, "keys/"+names[i], nil)
	}
	call(t, b, s, write, "keyrings/g", data{"recipients": names[:8]})
	var wg sync.WaitGroup
	for worker := range 12 {
		wg.Go(func() {
			for i := range 8 {
				path, op, body := "encrypt-keyring/g", write, data{"plaintext": sample}
				if worker%4 == 0 {
					path, op, body = "inventory", read, nil
				}
				if worker%4 == 1 {
					path = "encrypt/key000"
				}
				res, err := b.HandleRequest(t.Context(), &logical.Request{Storage: s, Operation: logical.Operation(op), Path: path, Data: body})
				if err != nil || res == nil || res.IsError() {
					t.Errorf("%d: request failed", i)
					return
				}
				if op == read {
					rows := res.Data["keys"].([]data)
					if len(rows) != len(names) {
						t.Error("inventory length")
						return
					}
					for j, name := range names {
						if rows[j]["name"] != name {
							t.Error("inventory out of order")
							return
						}
					}
				}
			}
		})
	}
	wg.Wait()
	p := &b.(*backend).public
	if p.count > maxPooledPublic {
		t.Fatal("pool bound exceeded")
	}
	for _, entries := range p.entries {
		for _, e := range entries {
			if e.PrivateKey != nil {
				t.Fatal("secret primary pooled")
			}
			for _, sub := range e.Subkeys {
				if sub.PrivateKey != nil {
					t.Fatal("secret subkey pooled")
				}
			}
		}
	}
	call(t, b, s, write, "keys/key000/disable", nil)
	rejectGroup(t, b, s, "encrypt-keyring/g", data{"plaintext": sample})
}
