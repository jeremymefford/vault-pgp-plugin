package main

import (
	"context"
	"errors"
	"flag"
	"testing"
)

func TestUsage(t *testing.T) {
	ctx := context.Background()
	if err := run(ctx, []string{"encrypt-file", "-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"unsupported"}, {"encrypt-file", "-key", "demo", "-in", "src", "-out", "dst"}} {
		if err := run(ctx, args); err == nil {
			t.Fatal("accepted incomplete options")
		}
	}
}
