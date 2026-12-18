package client

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestManagement(t *testing.T) {
	ctx := context.Background()
	c := mockClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body data
		if r.Method == "PUT" {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
		}
		var out data
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /v1/pgp/config":
			out = data{"pqc_mode": "required", "revision": 1}
		case "PUT /v1/pgp/config":
			if body["revision"] != float64(1) {
				t.Error(body)
			}
			out = body
		case "GET /v1/pgp/keys?list=true", "GET /v1/pgp/roles?list=true", "GET /v1/pgp/keyrings?list=true":
			out = data{"keys": []string{"demo"}}
		case "GET /v1/pgp/keyrings/demo":
			out = data{"recipients": []string{"demo"}, "revision": 4}
		case "GET /v1/pgp/roles/demo":
			out = data{"signing_key": "demo", "revision": 4}
		case "PUT /v1/pgp/keyrings/demo", "PUT /v1/pgp/roles/demo":
			if body["revision"] != float64(4) {
				t.Error(body)
			}
			out = body
		case "DELETE /v1/pgp/keyrings/demo", "DELETE /v1/pgp/roles/demo":
			w.WriteHeader(204)
			return
		case "PUT /v1/pgp/keys/demo/disable":
			if body["revision"] != float64(2) {
				t.Error(body)
			}
			out = data{"state": "disabled", "revision": 3}
		case "PUT /v1/pgp/inspect":
			out = data{"profile": "pqc-high", "pqc": true}
		case "PUT /v1/pgp/inspect/message":
			out = data{"authenticated": false}
		case "PUT /v1/pgp/reencrypt/demo":
			out = data{"ciphertext": "new"}
		case "PUT /v1/pgp/recover/demo":
			if body["generation"] != float64(1) || body["expected_fingerprint"] != "abc" {
				t.Error(body)
			}
			out = data{"plaintext": "AQI="}
		default:
			t.Fatal(r.Method, r.URL)
		}
		json.NewEncoder(w).Encode(data{"data": out})
	})
	cfg, err := c.Config(ctx)
	if err != nil || cfg.PQCMode != "required" {
		t.Fatal(cfg, err)
	}
	if _, err = c.SetConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	for _, list := range []func(context.Context) ([]string, error){c.ListKeys, c.ListRoles, c.ListKeyrings} {
		if items, err := list(ctx); err != nil || len(items) != 1 || items[0] != "demo" {
			t.Fatal(items, err)
		}
	}
	ring, err := c.Keyring(ctx, "demo")
	if err != nil || len(ring.Recipients) != 1 {
		t.Fatal(ring, err)
	}
	if err = c.PutKeyring(ctx, "demo", ring); err != nil {
		t.Fatal(err)
	}
	role, err := c.Role(ctx, "demo")
	if err != nil || role.SigningKey != "demo" {
		t.Fatal(role, err)
	}
	if err = c.PutRole(ctx, "demo", role); err != nil {
		t.Fatal(err)
	}
	if err = c.DeleteRole(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	if err = c.DeleteKeyring(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	key, err := c.ChangeKey(ctx, "demo", KeyChange{Action: "disable", Revision: 2})
	if err != nil || key.State != "disabled" {
		t.Fatal(key, err)
	}
	for _, action := range []string{"destroy", "../config", "unregistered"} {
		if _, err := c.ChangeKey(ctx, "demo", KeyChange{Action: action, Revision: 3}); err == nil {
			t.Fatal(action)
		}
	}
	if info, err := c.Inspect(ctx, "public"); err != nil || !info.PQC {
		t.Fatal(info, err)
	}
	if info, err := c.InspectMessage(ctx, "message"); err != nil || info["authenticated"] != false {
		t.Fatal(info, err)
	}
	if ciphertext, err := c.Reencrypt(ctx, "demo", "old"); err != nil || ciphertext != "new" {
		t.Fatal(ciphertext, err)
	}
	if p, err := c.Recover(ctx, "demo", 1, "abc", "old"); err != nil || string(p) != "\x01\x02" {
		t.Fatal(p, err)
	}
}
