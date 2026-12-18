package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/vault/api"
)

// ErrRedirect means Vault redirected an operation which could not be retried
// on the original endpoint. A Location header never selects a token recipient.
var ErrRedirect = errors.New("Vault redirected the request during failover")

// ConfigureFailover replaces the general-purpose Vault retry and redirect
// settings on a dedicated Config. Call after TLS setup, before api.NewClient.
// Use a stable endpoint that resumes forwarding after a leadership change.
// The caller should set a deadline covering all attempts. No mutations,
// wrapped requests, ambiguous transport failures or generic 5xxs are replayed.
func ConfigureFailover(cfg *api.Config, mount string) error {
	if cfg == nil || cfg.HttpClient == nil {
		return errors.New("expected Vault config with HTTP client")
	}
	mount = strings.TrimSuffix(mount, "/")
	for _, part := range strings.Split(mount, "/") {
		if !segment.MatchString(part) {
			return errors.New("invalid mount path")
		}
	}
	prefix := "/v1/" + mount + "/"
	hc := *cfg.HttpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cfg.HttpClient = &hc
	cfg.DisableRedirects = true
	cfg.MaxRetries = 10
	cfg.Backoff = func(_, _ time.Duration, attempt int, _ *http.Response) time.Duration {
		// Equal jitter desynchronizes workers while bounding total sleep.
		cap := min(time.Second, (100*time.Millisecond)<<min(attempt, 4))
		return cap/2 + rand.N(cap/2)
	}
	cfg.CheckRetry = func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if err != nil || resp == nil {
			return false, err
		}
		switch {
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			// retryablehttp passes the error through on exhaustion. Vault
			// would otherwise treat a final 307 as a successful operation.
			return resp.StatusCode == http.StatusTemporaryRedirect && eligible(resp.Request, prefix), ErrRedirect
		case (resp.StatusCode == http.StatusInternalServerError || resp.StatusCode == http.StatusServiceUnavailable) && eligible(resp.Request, prefix):
			return leaderGap(resp), nil
		default:
			return false, nil
		}
	}
	return nil
}

func eligible(r *http.Request, prefix string) bool {
	if r == nil || r.URL == nil || r.URL.Scheme != "https" || r.URL.RawQuery != "" || r.URL.RawPath != "" ||
		r.Header.Get("X-Vault-Wrap-TTL") != "" || !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	route := strings.TrimPrefix(r.URL.Path, prefix)
	if r.Method == http.MethodGet {
		for _, head := range []string{"keys/", "export/public/"} {
			if name, ok := strings.CutPrefix(route, head); ok && resource.MatchString(name) {
				return true
			}
		}
	}
	if r.Method != http.MethodPut || r.GetBody == nil {
		return false
	}
	op, name, ok := strings.Cut(route, "/")
	if !ok || !resource.MatchString(name) {
		return false
	}
	switch op {
	case "encrypt", "decrypt", "sign", "verify", "encrypt-keyring", "decrypt-keyring", "verify-keyring", "sign-encrypt", "decrypt-verify":
		return true
	}
	return false
}

type replayBody struct {
	io.Reader
	io.Closer
}

// Inspect only a bounded prefix. Preserve every byte for the SDK's normal
// error path, including when the caller exhausts the retry budget.
func leaderGap(resp *http.Response) bool {
	if resp.Body == nil {
		return false
	}
	prefix, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	resp.Body = replayBody{io.MultiReader(bytes.NewReader(prefix), resp.Body), resp.Body}
	expected := `{"errors":["local node not active but active cluster node not found"]}`
	if resp.StatusCode == http.StatusServiceUnavailable {
		expected = `{"errors":["no active Vault instance found"]}`
	}
	return err == nil && len(prefix) < 1024 && string(bytes.TrimSpace(prefix)) == expected
}
