package backend

import (
	"github.com/hashicorp/vault/sdk/logical"
	"testing"
)

func setup(t *testing.T) (logical.Backend, logical.Storage) {
	t.Helper()
	conf := logical.TestBackendConfig()
	conf.StorageView = &logical.InmemStorage{}
	b, err := Factory(t.Context(), conf)
	if err != nil {
		t.Fatal(err)
	}
	return b, conf.StorageView
}
func call(t *testing.T, b logical.Backend, s logical.Storage, op logical.Operation, path string, input data) data {
	t.Helper()
	resp, err := b.HandleRequest(t.Context(), &logical.Request{Storage: s, Operation: op, Path: path, Data: input})
	if err != nil {
		t.Fatalf("%s %s: %v", op, path, err)
	}
	if resp == nil {
		return nil
	}
	if resp.IsError() {
		t.Fatalf("%s %s: %v", op, path, resp.Error())
	}
	return resp.Data
}
