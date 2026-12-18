package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"

	"github.com/jeremymefford/vault-pgp-plugin/internal/cert"
)

type cancelReader struct {
	ctx context.Context
	src io.Reader
}

func (r cancelReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}

// EncryptFile encrypts a regular file locally to an independently pinned
// composite recipient. Destination must be new and in a trusted directory.
// Only the recipient's public certificate and metadata travel over Vault RPC.
func (c *Client) EncryptFile(ctx context.Context, name, pin, source, destination string) error {
	expected, err := hex.DecodeString(pin)
	if err != nil || len(expected) != 32 {
		return errors.New("expected 64 hexadecimal primary fingerprint digits")
	}
	meta, err := c.Key(ctx, name)
	if err != nil {
		return err
	}
	if meta.RecoveryOnly || meta.State != "active" || meta.Revision < 1 || !strings.EqualFold(meta.Fingerprint, pin) || (meta.Profile != "pqc-hybrid" && meta.Profile != "pqc-high") {
		return errors.New("expected an active pinned composite recipient")
	}
	public, err := c.ExportPublic(ctx, name)
	if err != nil {
		return err
	}
	e, err := cert.Parse([]byte(public), false, nil)
	if err != nil {
		return err
	}
	profile, err := cert.Profile(e)
	if err != nil || profile != meta.Profile || !bytes.Equal(expected, e.PrimaryKey.Fingerprint) {
		return errors.New("certificate does not match pinned recipient")
	}
	cfg := &packet.Config{DefaultCipher: packet.CipherAES256, AEADConfig: &packet.AEADConfig{}}
	key, ok := e.EncryptionKey(time.Now(), cfg)
	if !ok {
		return errors.New("no valid recipient encryption key")
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("input must be a regular file")
	}
	out, err := os.CreateTemp(filepath.Dir(destination), ".vault-pgp-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	writer, err := pgp.Encrypt(out, []*pgp.Entity{e}, nil, nil, nil, cfg)
	if err != nil {
		return err
	}
	written, err := io.Copy(writer, cancelReader{ctx, in})
	if err != nil {
		return err
	}
	if written != info.Size() {
		return errors.New("input size changed during encryption")
	}
	if err = writer.Close(); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if _, err = out.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = checkEnvelope(cancelReader{ctx, out}, key.PublicKey); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	current, err := c.Key(ctx, name)
	if err != nil {
		return err
	}
	active, ok := e.EncryptionKey(time.Now(), cfg)
	if current != meta || !ok || !bytes.Equal(active.PublicKey.Fingerprint, key.PublicKey.Fingerprint) {
		return errors.New("recipient changed during encryption")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// Link, unlike Rename, never replaces an existing destination.
	return os.Link(out.Name(), destination)
}

// Verify negotiated wire parameters, including the selected encryption subkey.
func checkEnvelope(r io.Reader, key *packet.PublicKey) error {
	rejected := errors.New("expected one composite v6 recipient and AES-256 SEIPDv2")
	p, err := packet.Read(r)
	k, ok := p.(*packet.EncryptedKey)
	if err != nil || !ok || k.Version != 6 || k.KeyVersion != 6 || k.Algo != key.PubKeyAlgo ||
		(k.Algo != packet.PubKeyAlgoMlkem768X25519 && k.Algo != packet.PubKeyAlgoMlkem1024X448) ||
		!bytes.Equal(k.KeyFingerprint, key.Fingerprint) {
		return rejected
	}
	p, err = packet.Read(r)
	body, ok := p.(*packet.SymmetricallyEncrypted)
	if err != nil || !ok || !body.IntegrityProtected || body.Version != 2 || body.Cipher != packet.CipherAES256 {
		return rejected
	}
	switch body.Mode {
	case packet.AEADModeEAX, packet.AEADModeOCB, packet.AEADModeGCM:
	default:
		return rejected
	}
	n, err := io.Copy(io.Discard, body.Contents)
	if err != nil || n < 32 {
		return rejected
	}
	if _, err = io.ReadFull(r, make([]byte, 1)); err != io.EOF {
		return rejected
	}
	return nil
}
