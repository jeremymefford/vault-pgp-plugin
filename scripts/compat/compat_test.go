//go:build compat

package compat

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
	"github.com/jeremymefford/vault-pgp-plugin/internal/message"
)

// A peer validates go.sig, publishes peer.pub, peer.sig, and peer.pgp,
// signals readiness, then waits for EOF before decrypting go.pgp.
func TestPeer(t *testing.T) {
	peer := os.Getenv("COMPAT_PEER")
	if !filepath.IsAbs(peer) {
		t.Fatal("set COMPAT_PEER to the absolute test peer executable")
	}
	for _, profile := range []string{"gnupg", "legacy-rsa", "pqc-hybrid", "pqc-high"} {
		t.Run(profile, func(t *testing.T) {
			strict := profile == "pqc-hybrid" || profile == "pqc-high"
			dir := t.TempDir()
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			write := func(name string, b []byte) { t.Helper(); check(os.WriteFile(filepath.Join(dir, name), b, 0600)) }
			read := func(name string) []byte {
				t.Helper()
				b, err := os.ReadFile(filepath.Join(dir, name))
				check(err)
				return b
			}
			text := []byte("OpenPGP exchange\n")
			bits := 0
			if profile == "legacy-rsa" {
				bits = 3072
			}
			key, err := cert.Generate(profile, "Go", "go@example.test", bits, 0)
			check(err)
			pub, err := cert.Serialize(key, false)
			check(err)
			write("go.pub", pub)
			sig, err := message.Sign(key, text, strict)
			check(err)
			write("go.sig", sig)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, peer, profile)
			cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "PATH=/usr/bin:/bin"}
			cmd.Dir = dir
			cmd.Stderr = os.Stderr
			stdout, err := cmd.StdoutPipe()
			check(err)
			stdin, err := cmd.StdinPipe()
			check(err)
			check(cmd.Start())
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					_ = cmd.Wait()
				}
			}()
			ready, err := bufio.NewReader(stdout).ReadString('\n')
			check(err)
			if ready != "ready\n" {
				t.Fatal("unexpected peer response")
			}
			other, err := cert.Parse(read("peer.pub"), false, nil)
			check(err)
			actual, err := cert.Profile(other)
			check(err)
			if profile != actual {
				t.Fatal(actual)
			}
			verified, err := message.Verify([]*pgp.Entity{other}, text, read("peer.sig"), strict)
			check(err)
			if !verified.Verified || verified.Signer != fmt.Sprintf("%X", other.PrimaryKey.Fingerprint) {
				t.Fatal("missing verified signer")
			}
			clear, err := message.Decrypt([]*pgp.Entity{key}, nil, read("peer.pgp"), strict, false)
			check(err)
			if !bytes.Equal(clear.Plaintext, text) {
				t.Fatal("wrong plaintext")
			}
			encrypted, err := message.Encrypt([]*pgp.Entity{other}, nil, text, strict)
			check(err)
			write("go.pgp", encrypted)
			check(stdin.Close())
			check(cmd.Wait())
		})
	}
}
