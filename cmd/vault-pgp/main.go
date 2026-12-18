// Command vault-pgp encrypts local files with a pinned Vault public certificate.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/hashicorp/vault/api"
	"github.com/jeremymefford/vault-pgp-plugin/pkg/client"
)

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("vault-pgp encrypt-file", flag.ContinueOnError)
	failover := flags.Bool("failover", false, "retry Vault leadership gaps on the original HTTPS endpoint")
	mount := flags.String("mount", "pgp", "Vault mount")
	key := flags.String("key", "", "recipient key name")
	pin := flags.String("fingerprint", "", "independently verified 64-hex primary fingerprint")
	in := flags.String("in", "", "input file")
	out := flags.String("out", "", "new binary OpenPGP output file")
	if len(args) == 0 || args[0] != "encrypt-file" {
		flags.Usage()
		if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
			return flag.ErrHelp
		}
		return errors.New("expected encrypt-file")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *key == "" || *pin == "" || *in == "" || *out == "" {
		return errors.New("encrypt-file requires -key, -fingerprint, -in and -out")
	}
	var cfg *api.Config
	if *failover {
		cfg = api.DefaultConfig()
		if cfg.Error != nil {
			return cfg.Error
		}
		if err := client.ConfigureFailover(cfg, *mount); err != nil {
			return err
		}
	}
	v, err := api.NewClient(cfg)
	if err != nil {
		return err
	}
	c, err := client.New(v, *mount)
	if err != nil {
		return err
	}
	return c.EncryptFile(ctx, *key, *pin, *in, *out)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
