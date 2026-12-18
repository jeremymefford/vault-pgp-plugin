package backend

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

func TestTargetedLifecycle(t *testing.T) {
	b, s := setup(t)
	put := func(path string, d data) data { return call(t, b, s, write, "keys/k"+path, d) }
	get := func(path string) data { return call(t, b, s, read, "keys/k"+path, nil) }
	put("", data{"expiration": "30d", "subkey_lifetime": "10d"})
	subs := get("/subkeys")["subkeys"].([]data)
	for _, sub := range subs {
		if sub["expires"].(int64)-sub["created"].(int64) != 10*86400 {
			t.Fatal(sub)
		}
	}
	path := "/subkeys/" + subs[1]["fingerprint"].(string)
	rejectGroup(t, b, s, "keys/k"+path+"/expire", data{"expiration": "7d", "revision": 2})
	rejectGroup(t, b, s, "keys/k"+path+"/expire", nil)
	put(path+"/expire", data{"expiration": "7d", "revision": 1})
	next := get("/subkeys")["subkeys"].([]data)
	if next[0]["expires"] != subs[0]["expires"] || next[1]["expires"].(int64)-subs[1]["created"].(int64) != 7*86400 {
		t.Fatal(next)
	}
	put(path+"/expire", data{"expiration": 0})
	if get("/subkeys")["subkeys"].([]data)[1]["expires"] != int64(0) {
		t.Fatal("expiry not cleared")
	}
	rejectGroup(t, b, s, "keys/k/subkeys/"+get("")["fingerprint"].(string)+"/revoke", nil)
	put(path+"/revoke", data{"reason": "retired", "revision": 3})
	next = get("/subkeys")["subkeys"].([]data)
	if next[0]["revoked"] != false || next[1]["revoked"] != true || get("")["state"] != "active" {
		t.Fatal(next)
	}
	rejectGroup(t, b, s, "keys/k"+path+"/expire", data{"expiration": "7d"})
	put("/identities", data{"name_real": "Extra", "email": "extra@example.test"})
	uid := "Extra <extra@example.test>"
	id := fmt.Sprintf("%X", sha256.Sum256([]byte(uid)))
	info := get("/identities")
	if info["ids"].(map[string]string)[id] != uid || info["states"].(map[string]string)[id] != "valid" {
		t.Fatal(info)
	}
	rejectGroup(t, b, s, "keys/k/identities/"+strings.Repeat("0", 64)+"/revoke", nil)
	put("/identities/"+id+"/revoke", data{"revision": 5})
	if get("/identities")["states"].(map[string]string)[id] != "revoked" {
		t.Fatal("uid revocation missing")
	}
}

func TestIndependentRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, s := setup(t)
		base := time.Now().Unix()
		keypath := "keys/k"
		put := func(path string, d data) data { return call(t, b, s, write, keypath+path, d) }
		get := func() data { return call(t, b, s, read, keypath, nil) }
		subs := func() []data { return call(t, b, s, read, keypath+"/subkeys", nil)["subkeys"].([]data) }
		tick := func() {
			t.Helper()
			if err := b.(*backend).periodic(t.Context(), &logical.Request{Storage: s}); err != nil {
				t.Fatal(err)
			}
		}
		k := put("", data{"rotation_period": "30d", "subkey_lifetime": "10d", "renew_before": "2d", "rotate_encryption_subkeys": false})
		if k["next_rotation"] != base+8*86400 || k["rotation_enabled"] != true {
			t.Fatal(k)
		}
		time.Sleep(8 * 24 * time.Hour)
		tick()
		tick()
		sk := subs()
		if len(sk) != 3 || sk[2]["sign"] != true || sk[2]["expires"] != base+18*86400 {
			t.Fatal(sk)
		}
		k = put("/config", data{"revision": 2, "rotate_encryption_subkeys": true})
		if k["next_rotation"] != base+8*86400 {
			t.Fatal(k)
		}
		tick()
		sk = subs()
		if len(sk) != 4 || sk[3]["encrypt"] != true {
			t.Fatal(sk)
		}
		time.Sleep(24 * time.Hour)
		put("/subkeys/"+sk[3]["fingerprint"].(string)+"/expire", data{"expiration": "5d"})
		if k = get(); k["next_rotation"] != base+11*86400 {
			t.Fatal(k)
		}
		time.Sleep(48 * time.Hour)
		tick()
		sk = subs()
		if len(sk) != 5 || sk[4]["encrypt"] != true || get()["next_rotation"] != base+16*86400 {
			t.Fatal(sk, get())
		}
		k = put("/config", data{"rotation_enabled": false})
		if k["next_rotation"] != int64(0) {
			t.Fatal(k)
		}
		time.Sleep(12 * 24 * time.Hour)
		tick()
		if len(subs()) != 5 {
			t.Fatal("paused rotation")
		}
		put("/config", data{"rotation_enabled": true})
		tick()
		tick()
		if len(subs()) != 7 {
			t.Fatal("overdue keys not refreshed")
		}
		put("/disable", nil)
		if get()["next_rotation"] != int64(0) {
			t.Fatal("disabled key scheduled")
		}
		put("/enable", nil)
		if get()["next_rotation"] != base+31*86400 {
			t.Fatal(get())
		}
		put("/config", data{"rotation_period": 0})
		if get()["rotation_enabled"] != false {
			t.Fatal(get())
		}
	})
}

func TestRotationSettings(t *testing.T) {
	b, s := setup(t)
	for _, d := range []data{
		{"rotation_enabled": true},
		{"rotation_period": "1h"},
		{"rotation_period": "1d", "rotate_signing_subkeys": false, "rotate_encryption_subkeys": false},
		{"subkey_lifetime": "3d", "renew_before": "3d"},
		{"renew_before": "1d"},
		{"rotation_period": "1d", "rotate_signing_subkeys": "on"},
	} {
		rejectGroup(t, b, s, "keys/schedule", d)
	}
	k := call(t, b, s, write, "keys/schedule", data{"rotation_enabled": true, "subkey_lifetime": "20d", "renew_before": "2d"})
	if k["next_rotation"].(int64)-k["created"].(int64) != 18*86400 {
		t.Fatal(k)
	}
	rejectGroup(t, b, s, "keys/schedule/config", nil)
	rejectGroup(t, b, s, "keys/schedule/config", data{"revision": 99, "renew_before": "1d"})
}
