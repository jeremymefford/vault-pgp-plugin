// Command failoverprobe exercises the typed Go client on the three disposable
// Enterprise nodes started by scripts/failover.py. Never print request data.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/jeremymefford/vault-pgp-plugin/pkg/client"
)

type config struct {
	Addresses           []string
	CA, Token, Key, Pin string
}

type stats struct {
	mu        sync.Mutex
	Status    map[int]int `json:"http_status"`
	Success   int         `json:"successes"`
	Errors    int         `json:"errors"`
	Recovered int         `json:"retried_successes"`
	Worst     int64       `json:"max_ms"`
}

type counterKey struct{}
type observer struct {
	base  http.RoundTripper
	stats *stats
}

func (o observer) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := o.base.RoundTrip(req)
	if n, ok := req.Context().Value(counterKey{}).(*int); ok {
		*n++
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		o.stats.mu.Lock()
		o.stats.Status[code]++
		o.stats.mu.Unlock()
	}
	return resp, err
}

func newClient(cfg config, addr string, s *stats) *client.Client {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Port() == "" || u.Path != "" {
		return nil
	}
	c := api.DefaultConfig()
	c.Address = addr
	c.Timeout = 8 * time.Second
	if c.ConfigureTLS(&api.TLSConfig{CACert: cfg.CA}) != nil {
		return nil
	}
	c.HttpClient.Transport = observer{c.HttpClient.Transport, s}
	if client.ConfigureFailover(c, "pgp") != nil {
		return nil
	}
	v, err := api.NewClient(c)
	if err != nil {
		return nil
	}
	v.SetToken(cfg.Token)
	pgp, err := client.New(v, "pgp")
	if err != nil {
		return nil
	}
	return pgp
}

func run() bool {
	var cfg config
	if json.NewDecoder(os.Stdin).Decode(&cfg) != nil || len(cfg.Addresses) != 3 || cfg.Token == "" || cfg.Pin == "" {
		return false
	}
	s := &stats{Status: make(map[int]int)}
	var clients []*client.Client
	for _, addr := range cfg.Addresses {
		c := newClient(cfg, addr, s)
		if c == nil {
			return false
		}
		clients = append(clients, c)
	}
	ctx := context.Background()
	msg := bytes.Repeat([]byte("a"), 1024)
	first := clients[0]
	ciphertext, err := first.Encrypt(ctx, cfg.Key, msg)
	if err != nil {
		return false
	}
	signature, err := first.Sign(ctx, cfg.Key, msg)
	if err != nil {
		return false
	}
	signed, err := first.SignEncrypt(ctx, "ops", msg)
	if err != nil {
		return false
	}
	call := func(ctx context.Context, c *client.Client, i int) bool {
		switch i % 8 {
		case 0:
			x, e := c.Encrypt(ctx, cfg.Key, msg)
			return e == nil && x != ""
		case 1:
			x, e := c.Decrypt(ctx, cfg.Key, ciphertext)
			return e == nil && bytes.Equal(x, msg)
		case 2:
			x, e := c.Sign(ctx, cfg.Key, msg)
			return e == nil && x != ""
		case 3:
			x, e := c.Verify(ctx, cfg.Key, msg, signature)
			return e == nil && x.Valid && x.Signer == cfg.Pin
		case 4:
			x, e := c.SignEncrypt(ctx, "ops", msg)
			return e == nil && x != ""
		case 5:
			x, e := c.DecryptVerify(ctx, "ops", signed)
			return e == nil && bytes.Equal(x, msg)
		case 6:
			x, e := c.EncryptKeyring(ctx, "multi", msg)
			return e == nil && x != ""
		default:
			x, e := c.Key(ctx, cfg.Key)
			return e == nil && x.Fingerprint == cfg.Pin && x.State == "active"
		}
	}
	for _, c := range clients {
		for i := range 8 {
			if !call(ctx, c, i) {
				return false
			}
		}
	}
	var wg sync.WaitGroup
	fmt.Println("ready")
	end := time.Now().Add(10 * time.Second)
	for i := range 24 {
		c := clients[i%3]
		wg.Go(func() {
			for seq := i; time.Now().Before(end); seq++ {
				attempts := 0
				begin := time.Now()
				ok := call(context.WithValue(ctx, counterKey{}, &attempts), c, seq)
				elapsed := time.Since(begin).Milliseconds()
				s.mu.Lock()
				s.Worst = max(elapsed, s.Worst)
				if ok {
					s.Success++
					if attempts > 1 {
						s.Recovered++
					}
				} else {
					s.Errors++
				}
				s.mu.Unlock()
				if !ok {
					time.Sleep(50 * time.Millisecond)
				}
			}
		})
	}
	wg.Wait()
	return json.NewEncoder(os.Stdout).Encode(s) == nil
}

func main() {
	if !run() {
		os.Exit(1)
	}
}
