// Package backend implements the Vault logical secrets engine. Each mount owns
// its lock and reads authoritative records from Vault on every request.
package backend

import (
	"context"
	"crypto/fips140"
	"errors"
	"regexp"
	"strings"
	"sync"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

const Version = "v0.5.0-dev"

type backend struct {
	*framework.Backend
	mu      sync.RWMutex
	public  publicPool
	stripes [64]sync.RWMutex
	slots   chan struct{}
	kdf     chan struct{}
}

func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	if fips140.Enforced() {
		return nil, errors.New("OpenPGP provider does not support Go FIPS-only enforcement")
	}
	b := &backend{kdf: make(chan struct{}, 2), slots: make(chan struct{}, 8)}
	b.Backend = &framework.Backend{
		BackendType: logical.TypeLogical, RunningVersion: Version,
		Help:         "OpenPGP certificates, keyrings, and cryptographic operations. Composite encryption and signatures are required by default.",
		PathsSpecial: &logical.Paths{SealWrapStorage: []string{"keys/", "history/", "private/"}},
		PeriodicFunc: b.periodic,
	}
	b.Paths = b.routes()
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

const namePattern = "[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}"

var fullFingerprint = regexp.MustCompile("^(?:[A-F0-9]{40}|[A-F0-9]{64})$")
var validName = regexp.MustCompile("^" + namePattern + "$")

type data = map[string]any
type problem string

func (p problem) Error() string { return string(p) }

type request struct {
	ctx          context.Context
	store        logical.Storage
	fields       *framework.FieldData
	name         string
	op           logical.Operation
	config       config
	records      map[string]*key
	pool         *publicPool
	cryptoSecond int64
}

func (r *request) str(field string) string { return r.fields.Get(field).(string) }
func (r *request) num(field string) int    { return r.fields.Get(field).(int) }
func (r *request) has(field string) bool   { _, ok := r.fields.Raw[field]; return ok }

type handler func(*request) (data, error)

const (
	read   = logical.ReadOperation
	write  = logical.UpdateOperation
	list   = logical.ListOperation
	remove = logical.DeleteOperation
)

func (b *backend) routes() []*framework.Path {
	var routes []*framework.Path
	// Each entry gets an independent Vault ACL path. Crypto POSTs are read-only
	// with respect to storage and can execute concurrently.
	route := func(path, fields string, fn handler, mutating bool, ops ...logical.Operation) {
		p := &framework.Path{Pattern: path, HelpSynopsis: "OpenPGP " + path,
			Fields: map[string]*framework.FieldSchema{}, Operations: map[logical.Operation]framework.OperationHandler{}}
		for _, param := range []string{"name", "member", "fingerprint", "id"} {
			if strings.Contains(path, ":"+param) {
				p.Pattern = strings.ReplaceAll(p.Pattern, ":"+param, "(?P<"+param+">"+namePattern+")")
				fields += " " + param
			}
		}
		for _, field := range strings.Fields(fields) {
			typ := framework.TypeString
			switch field {
			case "recovery_only_profiles":
				typ = framework.TypeCommaStringSlice
			case "batch_input":
				typ = framework.TypeSlice
			case "allow_passphrase", "allow_legacy_encryption", "allow_legacy_decryption", "require_pqc_signatures", "allow_classical_fallback", "allow_mixed_recipients", "use_default_signer", "exportable", "rotation_enabled", "rotate_signing_subkeys", "rotate_encryption_subkeys":
				typ = framework.TypeBool
			case "minimum_valid_signatures", "max_plaintext_bytes", "max_message_bytes", "max_certificate_bytes", "max_recipients", "max_bulk_certificates", "revision", "bits", "generation", "limit":
				typ = framework.TypeInt
			case "recipients", "signers", "decryptors", "usage":
				typ = framework.TypeCommaStringSlice
			case "expiration", "rotation_period", "subkey_lifetime", "renew_before":
				typ = framework.TypeDurationSecond
			}
			p.Fields[field] = &framework.FieldSchema{Type: typ, Description: strings.ReplaceAll(field, "_", " ")}
			switch field {
			case "plaintext", "ciphertext", "input", "signature", "message", "public_key":
				p.Fields[field+"_parts"] = &framework.FieldSchema{Type: framework.TypeSlice, Description: "Ordered string portions of " + field + " for large requests"}
			}
		}
		for _, op := range ops {
			p.Operations[op] = &framework.PathOperation{Callback: b.handle(fn, mutating && (op == write || op == remove)), Summary: p.HelpSynopsis, ForwardPerformanceStandby: true, ForwardPerformanceSecondary: true}
		}
		routes = append(routes, p)
	}
	route("config", "pqc_mode revision", settings, true, read, write)
	route("config/crypto-policy", policyFields, cryptoPolicy, true, read, write)
	route("passphrase/encrypt", "format plaintext passphrase", passwordMessage(true), false, write)
	route("passphrase/decrypt", "format ciphertext passphrase", passwordMessage(false), false, write)
	route("health", "", health, false, read)
	route("capabilities", "", capabilities, false, read)
	route("inventory", "limit after", inventory, false, read)
	route("fingerprints/:fingerprint", "", fingerprintLookup, false, read)
	route("maintenance/rebuild", "limit after", rebuild, true, write)
	for _, kind := range []string{"keys", "keyrings", "roles"} {
		route(kind+"/?", "", func(r *request) (data, error) {
			names, err := r.store.List(r.ctx, kind+"/")
			if names == nil {
				names = []string{}
			}
			return data{"keys": names}, err
		}, false, list)
	}
	const scheduleFields = "rotation_period subkey_lifetime renew_before rotate_signing_subkeys rotate_encryption_subkeys rotation_enabled"
	route("keys/:name", "profile name_real email bits expiration exportable "+scheduleFields, keyEndpoint, true, read, write)
	route("keys/:name/config", "revision "+scheduleFields, schedule, true, write)
	route("keys/:name/identities", "name_real email revision", identities, true, read, write)
	route("keys/:name/subkeys", "usage expiration revision", subkeys, true, read, write)
	route("keys/:name/subkeys/:fingerprint/expire", "expiration revision", subkeyAction("expire"), true, write)
	route("keys/:name/subkeys/:fingerprint/revoke", "reason revision", subkeyAction("revoke"), true, write)
	route("keys/:name/identities/:id/revoke", "revision", revokeIdentityID, true, write)
	route("keys/:name/versions", "", versions, false, read)
	route("keys/:name/retire-primary", "generation expected_fingerprint revision", retirePrimary, true, write)
	route("verify-history/:name", "generation expected_fingerprint input signature format", verifyHistory, false, write)
	route("keys/:name/pqc-status", "", keyStatus, false, read)
	for _, action := range []string{"rotate", "disable", "enable", "archive", "revoke", "destroy", "approve", "distrust", "migrate", "rotate-primary"} {
		fields := "revision"
		switch action {
		case "approve", "destroy":
			fields += " expected_fingerprint"
		case "revoke":
			fields += " reason subkey"
		case "migrate", "rotate-primary":
			fields += " profile name_real email expiration bits"
		}
		route("keys/:name/"+action, fields, func(r *request) (data, error) { return r.change(action) }, true, write)
	}
	route("export/public/:name", "generation", exportPublic, false, read)
	route("import/public/:name", "public_key expected_fingerprint format", importKey("public"), true, write)
	route("import/private/:name", "private_key passphrase expected_fingerprint format exportable", importKey("private"), true, write)
	route("import/subkeys/:name", "private_key passphrase expected_fingerprint format", importKey("subkeys"), true, write)
	route("import/refresh-subkeys/:name", "private_key passphrase expected_fingerprint format revision", refreshSubkeys, true, write)
	route("import/keyring", "public_key format", stageBundle, true, write)
	route("export/private/:name", "expected_fingerprint passphrase", exportPrivate, false, write)
	route("inspect", "public_key format", inspect, false, write)
	route("inspect/message", "ciphertext format", inspectMessage, false, write)
	route("import/update/:name", "public_key format revision", updatePublic, true, write)
	route("import/revocation/:name", "revocation format revision", importRevocation, true, write)
	route("export/revocation/:name", "reason", exportRevocation, false, write)
	route("keys/:name/expire", "expiration revision", func(r *request) (data, error) { return r.change("expire") }, true, write)
	route("keys/:name/identities/revoke", "identity revision", func(r *request) (data, error) { return r.change("revoke-identity") }, true, write)
	route("keyrings/:name/import", "public_key format revision", ringImport, true, write)
	route("keyrings/:name/changes", "", membershipHistory, false, read)
	route("keyrings/:name", "recipients signers decryptors default_signer revision", ringEndpoint, true, read, write, remove)
	route("keyrings/:name/export", "", ringExport, false, read)
	route("keyrings/:name/members/:member", "usage revision", ringMember, true, write, remove)
	route("keyrings/:name/search", "query", ringSearch, false, write)
	route("keyrings/:name/pqc-status", "", ringStatus, false, read)
	route("roles/:name", "signing_key decryption_key keyring use_default_signer minimum_valid_signatures revision", roleEndpoint, true, read, write, remove)
	for _, op := range []string{"encrypt", "encrypt-keyring", "sign-encrypt", "decrypt", "decrypt-keyring", "decrypt-verify", "sign", "verify", "verify-keyring", "reencrypt", "recover"} {
		fields := "format "
		switch op {
		case "encrypt", "encrypt-keyring", "sign-encrypt":
			fields += "plaintext"
		case "sign":
			fields += "input"
		case "verify", "verify-keyring":
			fields += "input signature"
		case "recover":
			fields += "ciphertext generation expected_fingerprint"
		default:
			fields += "ciphertext"
		}
		route(op+"/:name", fields, func(r *request) (data, error) { return r.crypto(op) }, false, write)
	}
	for _, op := range []string{"encrypt", "decrypt", "sign", "verify"} {
		route("batch/"+op+"/:name", "batch_input format", func(r *request) (data, error) { return r.batch(op) }, false, write)
	}
	for _, kind := range []string{"embedded", "cleartext"} {
		format := ""
		if kind == "embedded" {
			format = " format"
		}
		route("sign-"+kind+"/:name", "input"+format, func(r *request) (data, error) { return r.signedMessage("sign", kind == "cleartext") }, false, write)
		for _, op := range []string{"verify", "verify-keyring"} {
			route(op+"-"+kind+"/:name", "message"+format, func(r *request) (data, error) { return r.signedMessage(op, kind == "cleartext") }, false, write)
		}
	}
	return routes
}

func (b *backend) handle(fn handler, mutation bool) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request, f *framework.FieldData) (resp *logical.Response, err error) {
		// Never surface parser internals, raw packet data, or passphrases.
		defer func() {
			if recover() != nil {
				resp = nil
				err = errors.New("OpenPGP operation failed")
			}
		}()
		for k := range req.Data {
			if f.Schema[k] == nil || k == "name" || k == "member" || k == "fingerprint" || k == "id" {
				return logical.ErrorResponse("unexpected parameter"), nil
			}
		}
		if f.Schema["passphrase"] != nil {
			select {
			case b.kdf <- struct{}{}:
				defer func() { <-b.kdf }()
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		select {
		case b.slots <- struct{}{}:
			defer func() { <-b.slots }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		name, _ := f.Raw["name"].(string)
		defer b.acquire(req.Path, name, mutation)()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r := &request{pool: &b.public, records: make(map[string]*key), ctx: ctx, store: req.Storage, fields: f, name: name, op: req.Operation}
		if err := r.readConfig(); err != nil {
			return nil, err
		}
		out, err := fn(r)
		var bad problem
		if errors.As(err, &bad) {
			return logical.ErrorResponse("%s", bad), nil
		}
		if err != nil {
			return nil, err
		}
		if out == nil {
			return nil, nil
		}
		r.releasePublic()
		resp = &logical.Response{Data: out}
		if warning, ok := out["warning"].(string); ok {
			resp.AddWarning(warning)
		}
		return resp, nil
	}
}
