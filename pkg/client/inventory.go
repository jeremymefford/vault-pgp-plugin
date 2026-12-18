package client

import (
	"context"
	"errors"
	"strconv"
)

type Health struct {
	Version             string `json:"version"`
	Schema              int    `json:"schema"`
	PQCMode             string `json:"pqc_mode"`
	GoFIPSEnabled       bool   `json:"go_fips_enabled"`
	GoCryptoModule      string `json:"go_crypto_module"`
	PluginFIPSValidated bool   `json:"plugin_fips_validated"`
}
type Capabilities struct {
	RecoveryOnlyProfiles []string `json:"recovery_only_profiles"`
	Profiles             []string `json:"profiles"`
	DefaultProfile       string   `json:"default_profile"`
	PQCMode              string   `json:"pqc_mode"`
	PrivateExport        bool     `json:"private_export"`
	PrivateExportPolicy  string   `json:"private_export_policy"`
	MaxPlaintextBytes    int      `json:"max_plaintext_bytes"`
	MaxRecipients        int      `json:"max_recipients"`
	MaxRecordBytes       int      `json:"max_record_bytes"`
	MaxCertificateBytes  int      `json:"max_certificate_bytes"`
	MaxBatchItems        int      `json:"max_batch_items"`
}
type Inventory struct {
	Keys    []Key  `json:"keys"`
	PQCMode string `json:"pqc_mode"`
}

func (c *Client) Health(ctx context.Context) (Health, error) {
	return decode[Health](c.call(ctx, "health", nil))
}
func (c *Client) Capabilities(ctx context.Context) (Capabilities, error) {
	return decode[Capabilities](c.call(ctx, "capabilities", nil))
}

// Inventory follows every page. Use InventoryPage to bound client memory.
func (c *Client) Inventory(ctx context.Context) (Inventory, error) {
	var out Inventory
	for after := ""; ; {
		page, err := c.InventoryPage(ctx, 1000, after)
		if err != nil {
			return Inventory{}, err
		}
		out.Keys = append(out.Keys, page.Keys...)
		out.PQCMode = page.PQCMode
		if page.Next == "" {
			return out, nil
		}
		after = page.Next
	}
}

type KeyStatus struct {
	Key
	RecordBytes         int  `json:"record_bytes"`
	RecordLimit         int  `json:"record_limit_bytes"`
	CertificateLimit    int  `json:"certificate_limit_bytes"`
	PublicBytes         int  `json:"public_bytes"`
	PrivateBytes        int  `json:"private_bytes"`
	RotationOverdue     bool `json:"rotation_overdue"`
	PolicyAllowsProfile bool `json:"policy_allows_profile"`
	NearStorageLimit    bool `json:"near_storage_limit"`
}
type Subkey struct {
	Fingerprint                               string `json:"fingerprint"`
	AlgorithmID                               int    `json:"algorithm_id"`
	Created                                   int64  `json:"created"`
	Expires                                   int64  `json:"expires"`
	Encrypt, Sign, Selected, Revoked, Expired bool
}
type Version struct {
	Generation  int    `json:"generation"`
	Fingerprint string `json:"fingerprint"`
	Profile     string `json:"profile"`
	Created     int64  `json:"created"`
	Action      string `json:"action"`
}
type History struct {
	Versions               []Version       `json:"versions"`
	PrivateMaterialPresent map[string]bool `json:"private_material_present"`
}
type KeyringStatus struct {
	Name     string         `json:"name"`
	Revision int            `json:"revision"`
	PQC      bool           `json:"pqc"`
	Current  bool           `json:"current"`
	PQCMode  string         `json:"pqc_mode"`
	Members  []MemberStatus `json:"members"`
}
type MemberStatus struct {
	Name, Fingerprint, Profile, State string
	Current, PQC                      bool
}
type Match struct {
	Name, Fingerprint string
	Identities        []string
}

func (c *Client) resourceOperation(ctx context.Context, kind, name, operation string, body data) (data, error) {
	if !resource.MatchString(name) {
		return nil, errors.New("invalid resource name")
	}
	return c.call(ctx, kind+"/"+name+"/"+operation, body)
}
func (c *Client) KeyStatus(ctx context.Context, name string) (KeyStatus, error) {
	return decode[KeyStatus](c.resourceOperation(ctx, "keys", name, "pqc-status", nil))
}
func (c *Client) KeyringStatus(ctx context.Context, name string) (KeyringStatus, error) {
	return decode[KeyringStatus](c.resourceOperation(ctx, "keyrings", name, "pqc-status", nil))
}
func (c *Client) Versions(ctx context.Context, name string) (History, error) {
	return decode[History](c.resourceOperation(ctx, "keys", name, "versions", nil))
}
func (c *Client) Identities(ctx context.Context, name string) ([]string, error) {
	r, err := decode[struct{ Identities []string }](c.resourceOperation(ctx, "keys", name, "identities", nil))
	return r.Identities, err
}
func (c *Client) Subkeys(ctx context.Context, name string) ([]Subkey, error) {
	r, err := decode[struct{ Subkeys []Subkey }](c.resourceOperation(ctx, "keys", name, "subkeys", nil))
	return r.Subkeys, err
}

// SearchKeyring returns discovery hints. Approve a fingerprint independently.
func (c *Client) SearchKeyring(ctx context.Context, name, query string) ([]Match, error) {
	r, err := decode[struct{ Matches []Match }](c.resourceOperation(ctx, "keyrings", name, "search", data{"query": query}))
	return r.Matches, err
}

// PutMember replaces just one member's uses and invalidates role bindings.
func (c *Client) PutMember(ctx context.Context, ring, member string, usage []string, revision int) (int, error) {
	if !resource.MatchString(member) || revision < 1 {
		return 0, errors.New("member and current revision required")
	}
	r, err := decode[struct{ Revision int }](c.resourceOperation(ctx, "keyrings", ring, "members/"+member, data{"usage": usage, "revision": revision}))
	return r.Revision, err
}
func (c *Client) RemoveMember(ctx context.Context, ring, member string, revision int) error {
	if !resource.MatchString(ring) || !resource.MatchString(member) || revision < 1 {
		return errors.New("ring, member and current revision required")
	}
	_, err := c.logical.DeleteWithDataWithContext(ctx, c.mount+"keyrings/"+ring+"/members/"+member, map[string][]string{"revision": {strconv.Itoa(revision)}})
	return err
}
func (c *Client) ExportPublicGeneration(ctx context.Context, name string, generation int) (string, error) {
	if !resource.MatchString(name) || generation < 1 {
		return "", errors.New("key and positive generation required")
	}
	s, err := c.logical.ReadWithDataWithContext(ctx, c.mount+"export/public/"+name, map[string][]string{"generation": {strconv.Itoa(generation)}})
	if err != nil {
		return "", err
	}
	if s != nil {
		if armor, ok := s.Data["public_key"].(string); ok && armor != "" {
			return armor, nil
		}
	}
	return "", errors.New("missing certificate")
}
