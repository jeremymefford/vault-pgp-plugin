package backend

import (
	"hash/fnv"
	"strings"
)

// Single-key reads and writes take one stripe. A group request takes all
// stripes in increasing order to observe one stable set of keys. Group and
// policy edits use the outer lock. No reader upgrades a held lock.
func (b *backend) acquire(path, name string, mutation bool) func() {
	root, tail, _ := strings.Cut(path, "/")
	one := name != "" && !strings.Contains(root, "keyring") && root != "roles" && root != "sign-encrypt" && root != "decrypt-verify" && root != "reencrypt"
	if root == "import" && tail == "keyring" {
		one = false
	}
	if !one && mutation {
		b.mu.Lock()
		return b.mu.Unlock
	}
	b.mu.RLock()
	if one {
		h := fnv.New32a()
		_, _ = h.Write([]byte(name))
		lock := &b.stripes[h.Sum32()%uint32(len(b.stripes))]
		if mutation {
			lock.Lock()
			return func() { lock.Unlock(); b.mu.RUnlock() }
		}
		lock.RLock()
		return func() { lock.RUnlock(); b.mu.RUnlock() }
	}
	for i := range b.stripes {
		b.stripes[i].RLock()
	}
	return func() {
		for i := len(b.stripes) - 1; i >= 0; i-- {
			b.stripes[i].RUnlock()
		}
		b.mu.RUnlock()
	}
}
