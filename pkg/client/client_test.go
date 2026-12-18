package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"
)

type transport http.HandlerFunc

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	f(w, req)
	resp := w.Result()
	resp.Request = req
	return resp, nil
}

func TestClient(t *testing.T) {
	handler := transport(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "test" {
			t.Error("missing test token")
		}
		var b data
		if r.Method == http.MethodPut {
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
				t.Error(err)
			}
		}
		switch r.URL.Path {
		case "/v1/team/pgp/keys/demo":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `{"data":{"fingerprint":"ABC","profile":"pqc-hybrid","generation":2,"state":"active"}}`)
				return
			}
			if b["email"] != "demo@example.test" || b["profile"] != nil {
				t.Error(b)
			}
			w.WriteHeader(204)
		case "/v1/team/pgp/keys/demo/rotate":
			if b == nil || len(b) != 0 {
				t.Error("expected empty object")
			}
			w.WriteHeader(204)
		case "/v1/team/pgp/sign-encrypt/send":
			if b["plaintext"] != "AP8=" || b["format"] != "armor" {
				t.Error(b)
			}
			fmt.Fprint(w, `{"data":{"ciphertext":"message"}}`)
		case "/v1/team/pgp/decrypt-verify/receive":
			if b["ciphertext"] != "message" {
				t.Error(b)
			}
			fmt.Fprint(w, `{"data":{"plaintext":"AP8=","signed":true,"verified":true,"signer":"ABC"}}`)
		case "/v1/team/pgp/decrypt-verify/unsigned":
			fmt.Fprint(w, `{"data":{"plaintext":"AP8="}}`)
		case "/v1/team/pgp/decrypt/bad":
			fmt.Fprint(w, `{"data":{"plaintext":"AP8=!"}}`)
		case "/v1/team/pgp/verify/demo":
			fmt.Fprint(w, `{"data":{"valid":true}}`)
		case "/v1/team/pgp/sign/denied":
			http.Error(w, `{"errors":["permission denied"]}`, 403)
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	})
	v, err := api.NewClient(&api.Config{Address: "https://vault.example.test", HttpClient: &http.Client{Transport: handler}})
	if err != nil {
		t.Fatal(err)
	}
	v.SetToken("test")
	if _, err := New(v, "../pgp"); err == nil {
		t.Fatal("accepted invalid mount")
	}
	c, err := New(v, "team/pgp/")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = c.CreateKey(ctx, "demo", "Demo", "demo@example.test", ""); err != nil {
		t.Fatal(err)
	}
	if err = c.Rotate(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	key, err := c.Key(ctx, "demo")
	if err != nil || key.Generation != 2 || key.Fingerprint != "ABC" {
		t.Fatal(key, err)
	}
	msg, err := c.SignEncrypt(ctx, "send", []byte{0, 255})
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.DecryptVerify(ctx, "receive", msg)
	if err != nil || string(p) != "\x00\xff" {
		t.Fatal(p, err)
	}
	if p, err := c.Decrypt(ctx, "bad", "message"); err == nil || p != nil {
		t.Fatal("returned malformed plaintext")
	}
	if p, err := c.DecryptVerify(ctx, "unsigned", "message"); err == nil || p != nil {
		t.Fatal("missing signature confirmation")
	}
	if v, err := c.Verify(ctx, "demo", nil, "signature"); err == nil || v.Valid {
		t.Fatal("accepted incomplete response")
	}
	_, err = c.Sign(ctx, "denied", nil)
	var resp *api.ResponseError
	if !errors.As(err, &resp) || resp.StatusCode != 403 {
		t.Fatal(err)
	}
	if err := c.Rotate(ctx, "../demo"); err == nil {
		t.Fatal("accepted invalid key")
	}
}

func TestSplitPayload(t *testing.T) {
	s := strings.Repeat("a", 1<<20+13)
	d := data{"input": s, "signature": "short"}
	splitPayload(d)
	parts := d["input_parts"].([]string)
	if d["input"] != nil || d["signature"] != "short" || len(parts) != 3 || strings.Join(parts, "") != s {
		t.Fatal("transport split changed input")
	}
}
