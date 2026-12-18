package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"github.com/hashicorp/vault/api"
	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

func mockClient(t *testing.T, handler transport) *Client {
	t.Helper()
	v, err := api.NewClient(&api.Config{Address: "https://vault.example.test", HttpClient: &http.Client{Transport: handler}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(v, "pgp")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEncryptFile(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "in")
	payload := bytes.Repeat([]byte("abcdefgh"), (1<<20)+1)
	if err := os.WriteFile(input, payload, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, profile := range []string{"pqc-hybrid", "pqc-high", "gnupg"} {
		t.Run(profile, func(t *testing.T) {
			e, err := cert.Generate(profile, "Alice", "alice@example.test", 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			pin := fmt.Sprintf("%X", e.PrimaryKey.Fingerprint)
			public, err := cert.Armor(e)
			if err != nil {
				t.Fatal(err)
			}
			meta := Key{Profile: profile, Fingerprint: pin, Revision: 1, Generation: 1, State: "active"}
			changed := false
			c := mockClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error(r.Method)
				}
				switch r.URL.Path {
				case "/v1/pgp/keys/demo":
					json.NewEncoder(w).Encode(data{"data": meta})
				case "/v1/pgp/export/public/demo":
					json.NewEncoder(w).Encode(data{"data": data{"public_key": public}})
					if changed {
						meta.Revision++
					}
				default:
					t.Error(r.URL.Path)
				}
			})
			out := filepath.Join(dir, profile)
			fail := func() {
				t.Helper()
				if err := c.EncryptFile(ctx, "demo", meta.Fingerprint, input, out); err == nil {
					t.Fatal("unexpected success")
				}
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatal("published incomplete output")
				}
			}
			meta.Fingerprint = strings.Repeat("a", 64)
			fail()
			if profile == "gnupg" {
				return
			}
			meta.Fingerprint = pin
			meta.RecoveryOnly = true
			fail()
			meta.RecoveryOnly = false
			meta.State = "disabled"
			fail()
			meta.State = "active"
			changed = true
			fail()
			changed = false
			if err := c.EncryptFile(ctx, "demo", pin, input, out); err != nil {
				t.Fatal(err)
			}
			if err := c.EncryptFile(ctx, "demo", pin, input, out); !os.IsExist(err) {
				t.Fatalf("expected existing output: %v", err)
			}
			f, err := os.Open(out)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			md, err := pgp.ReadMessage(f, pgp.EntityList{e}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			clear, err := io.ReadAll(md.UnverifiedBody)
			if err != nil || !bytes.Equal(clear, payload) {
				t.Fatalf("round trip failed: %v", err)
			}
			if err := cert.Revoke(e, "", "retired"); err != nil {
				t.Fatal(err)
			}
			public, err = cert.Armor(e)
			if err != nil {
				t.Fatal(err)
			}
			out += ".revoked"
			fail()
		})
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, ".vault-pgp-*")); len(matches) > 0 {
		t.Fatal("temporary files left behind")
	}
}
