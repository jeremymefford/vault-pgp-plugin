package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
)

const noLeaderBody = `{"errors":["local node not active but active cluster node not found"]}`

func haTestClient(t *testing.T, handler transport) *api.Client {
	t.Helper()
	cfg := &api.Config{Address: "https://vault.example.test", HttpClient: &http.Client{Transport: handler}}
	if err := ConfigureFailover(cfg, "team/pgp/"); err != nil {
		t.Fatal(err)
	}
	cfg.Backoff = func(_, _ time.Duration, _ int, _ *http.Response) time.Duration { return 0 }
	v, err := api.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFailoverReplay(t *testing.T) {
	var attempts int
	var original string
	v := haTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		attempts++
		raw, err := io.ReadAll(r.Body)
		if attempts == 1 {
			original = string(raw)
		}
		if err != nil || len(raw) == 0 || string(raw) != original || r.URL.Host != "vault.example.test" || r.Header.Get("X-Vault-Namespace") != "engineering/" {
			t.Error("changed replay target, namespace or body")
		}
		switch attempts {
		case 1:
			w.Header().Set("Location", "https://other.example.test/v1/team/pgp/encrypt/mail")
			w.WriteHeader(307)
		case 2:
			http.Error(w, noLeaderBody, 500)
		case 3:
			http.Error(w, `{"errors":["no active Vault instance found"]}`, 503)
		default:
			fmt.Fprint(w, `{"data":{"ciphertext":"result"}}`)
		}
	})
	v.SetNamespace("engineering/")
	c, err := New(v, "team/pgp")
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.Encrypt(t.Context(), "mail", []byte("test"))
	if err != nil || out != "result" || attempts != 4 {
		t.Fatalf("attempts=%d err=%v", attempts, err)
	}
}

func TestFailoverLimits(t *testing.T) {
	for _, tc := range []struct {
		route    string
		status   int
		body     string
		attempts int
	}{
		{"encrypt/k", 307, "", 11},
		{"encrypt/k", 500, noLeaderBody, 11},
		{"encrypt/k", 500, `{"errors":["internal error"]}`, 1},
		{"encrypt/k", 500, noLeaderBody + strings.Repeat(" ", 2048), 1},
		{"sign/k", 403, noLeaderBody, 1},
		{"verify/k", 400, noLeaderBody, 1},
		{"decrypt/k", 503, noLeaderBody, 1},
		{"decrypt/k", 503, `{"errors":["no active Vault instance found"]}`, 11},
		{"decrypt/k", 503, `{"errors":["Vault is sealed"]}`, 1},
		{"encrypt/k", 301, "", 1},
		{"keys/k/rotate", 307, "", 1},
		{"keys/k", 500, noLeaderBody, 1},
		{"export/private/k", 500, noLeaderBody, 1},
		{"config", 307, "", 1},
		{"sign/k/extra", 307, "", 1},
		{"encrypt/k", 429, "", 1},
	} {
		t.Run(fmt.Sprint(tc.route, tc.status), func(t *testing.T) {
			calls := 0
			v := haTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			_, err := v.Logical().WriteWithContext(t.Context(), "team/pgp/"+tc.route, data{})
			if err == nil || calls != tc.attempts {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
			if tc.status < 400 && !errors.Is(err, ErrRedirect) {
				t.Error("redirect not surfaced")
			}
			if tc.status == 500 && tc.body == noLeaderBody {
				var response *api.ResponseError
				if !errors.As(err, &response) || len(response.Errors) != 1 {
					t.Error("lost Vault error")
				}
			}
		})
	}
}

func TestFailoverExclusions(t *testing.T) {
	cfg := &api.Config{HttpClient: &http.Client{}}
	if ConfigureFailover(cfg, "../pgp") == nil || ConfigureFailover(nil, "pgp") == nil {
		t.Fatal("accepted invalid configuration")
	}
	if err := ConfigureFailover(cfg, "pgp"); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://vault.example.test/v1/pgp/keys/k", nil)
	resp := &http.Response{StatusCode: 307, Request: req}
	if yes, _ := cfg.CheckRetry(t.Context(), resp, nil); !yes {
		t.Fatal("missed read")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if yes, err := cfg.CheckRetry(ctx, resp, nil); yes || !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	if yes, _ := cfg.CheckRetry(t.Context(), nil, io.ErrUnexpectedEOF); yes {
		t.Fatal("ambiguous network error retried")
	}
	for _, url := range []string{"http://vault.example.test/v1/pgp/keys/k", "https://vault.example.test/v1/other/keys/k", "https://vault.example.test/v1/pgp/keys/k?list=true", "https://vault.example.test/v1/pgp/export/private/k"} {
		r, _ := http.NewRequest("GET", url, nil)
		if eligible(r, "/v1/pgp/") {
			t.Fatal("unexpected retry route")
		}
	}
	req.Header.Set("X-Vault-Wrap-TTL", "60s")
	if yes, _ := cfg.CheckRetry(t.Context(), resp, nil); yes {
		t.Fatal("response wrapping retried")
	}
}
