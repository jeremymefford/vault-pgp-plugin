package message

import (
	"bytes"
	"os"
	"os/exec"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

func TestGnuPGOCB(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("GnuPG unavailable")
	}
	options, err := exec.Command("gpg", "--no-options", "--dump-options").Output()
	if err != nil || !bytes.Contains(options, []byte("--force-ocb\n")) {
		t.Skip("GnuPG has no --force-ocb option")
	}
	dir := t.TempDir()
	e := entity(t, packet.PubKeyAlgoEdDSA)
	var buf bytes.Buffer
	if err := e.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	key := dir + "/public.pgp"
	if err := os.WriteFile(key, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("gpg", "--no-options", "--homedir", dir, "--batch", "--no-autostart", "--force-ocb", "--cipher-algo", "AES256", "--recipient-file", key, "--encrypt")
	cmd.Stdin = bytes.NewBufferString("Hello OCB")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	ct, err := cmd.Output()
	if err != nil {
		t.Fatal(err, stderr.String())
	}
	info, err := Inspect(ct)
	if err != nil || info["aead_mode"] != "OCB" {
		t.Fatal(info, err)
	}
	res, err := Decrypt([]*pgp.Entity{e}, nil, ct, false, false)
	if err != nil || string(res.Plaintext) != "Hello OCB" {
		t.Fatal(res, err)
	}
}
