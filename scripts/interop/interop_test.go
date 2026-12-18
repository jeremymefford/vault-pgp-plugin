//go:build interop

package interop

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
	"github.com/jeremymefford/vault-pgp-plugin/internal/message"
)

// Both processes keep freshly generated secret keys in memory.
func TestRPGP(t *testing.T) {
	for _, profile := range []string{"pqc-hybrid", "pqc-high"} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			write := func(name string, b []byte, err error) {
				t.Helper()
				check(err)
				check(os.WriteFile(filepath.Join(dir, name), b, 0600))
			}
			read := func(name string) []byte {
				t.Helper()
				b, err := os.ReadFile(filepath.Join(dir, name))
				check(err)
				return b
			}
			text := []byte("RFC 9980 exchange\n")
			key, err := cert.Generate(profile, "Go", "go@example.test", 0, 0)
			check(err)
			pub, err := cert.Serialize(key, false)
			write("go.pub", pub, err)
			sig, err := message.Sign(key, text, true)
			write("go.sig", sig, err)

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			peer := exec.CommandContext(ctx, "rpgp-check", profile)
			peer.Dir = dir
			peer.Env = []string{}
			peer.Stderr = os.Stderr
			stdout, err := peer.StdoutPipe()
			check(err)
			stdin, err := peer.StdinPipe()
			check(err)
			check(peer.Start())
			defer func() {
				cancel()
				if peer.ProcessState == nil {
					_ = peer.Wait()
				}
			}()
			ready, err := bufio.NewReader(stdout).ReadString('\n')
			check(err)
			if ready != "ready\n" {
				t.Fatal("unexpected peer response")
			}

			other, err := cert.Parse(read("rust.pub"), false, nil)
			check(err)
			actual, err := cert.Profile(other)
			check(err)
			if profile != actual {
				t.Fatal(actual)
			}
			result, err := message.Verify([]*pgp.Entity{other}, text, read("rust.sig"), true)
			check(err)
			if !result.Verified {
				t.Fatal("Rust signature unverified")
			}
			clear, err := message.Decrypt([]*pgp.Entity{key}, nil, read("rust.pgp"), true, false)
			check(err)
			if !bytes.Equal(clear.Plaintext, text) {
				t.Fatal("unexpected Rust message")
			}
			encrypted, err := message.Encrypt([]*pgp.Entity{other}, nil, text, true)
			write("go.pgp", encrypted, err)
			check(stdin.Close())
			check(peer.Wait())
		})
	}
}
