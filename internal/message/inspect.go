package message

import (
	"bytes"
	"fmt"
	"io"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Inspect returns unverified public packet metadata. The cipher used by
// SEIPDv1 is hidden inside the encrypted session key.
func Inspect(raw []byte) (map[string]any, error) { return inspect(raw, false) }

// Accept only a sequence of PKESKs and one integrity-protected data packet.
// Inspect every recipient, including those for which we have no private key.
func inspect(data []byte, strict bool) (map[string]any, error) {
	if len(data) > maxMessage {
		return nil, errSize
	}
	r := bytes.NewReader(data)
	version := 0
	var recipients []map[string]any
	for r.Len() > 0 {
		raw := data[len(data)-r.Len():]
		tag := packetTag(raw[0])
		if tag != 1 && tag != 18 && (strict || tag != 20) {
			return nil, errMessage
		}
		p, err := packet.Read(r)
		if err != nil {
			return nil, errMessage
		}
		if v, ok := p.(*packet.EncryptedKey); ok {
			if len(recipients) >= maxRecipients || !encryptionAlgorithm(v.Algo, strict) || (version != 0 && version != v.Version) {
				return nil, errMessage
			}
			if strict && (v.Version != 6 || v.KeyVersion != 6) {
				return nil, errMessage
			}
			version = v.Version
			entry := map[string]any{"key_id": fmt.Sprintf("%016X", v.KeyId), "algorithm_id": int(v.Algo), "packet_version": version}
			if len(v.KeyFingerprint) > 0 {
				entry["fingerprint"] = fmt.Sprintf("%X", v.KeyFingerprint)
			}
			recipients = append(recipients, entry)
			continue
		}
		if len(recipients) == 0 {
			return nil, errMessage
		}
		var contents io.Reader
		var cipher packet.CipherFunction
		var mode packet.AEADMode
		var protection string
		switch v := p.(type) {
		case *packet.SymmetricallyEncrypted:
			if !v.IntegrityProtected || (v.Version == 2) != (version == 6) || (strict && v.Cipher != packet.CipherAES256) {
				return nil, errMessage
			}
			contents, cipher, mode = v.Contents, v.Cipher, v.Mode
			protection = fmt.Sprintf("SEIPDv%d", v.Version)
		case *packet.AEADEncrypted:
			// Tag 20 has unexported cipher and mode fields. Validate the wire
			// header separately before passing it to ReadMessage.
			if strict || version != 3 {
				return nil, errMessage
			}
			cipher = ocbCipher(raw)
			if cipher == 0 {
				return nil, errMessage
			}
			contents, mode, protection = v.Contents, packet.AEADModeOCB, "AEADv1"
		default:
			return nil, errMessage
		}
		n, err := io.Copy(io.Discard, contents)
		if err != nil || r.Len() != 0 || n < 32 {
			return nil, errMessage
		}
		out := map[string]any{"recipients": recipients, "protection": protection, "authenticated": false}
		if mode != 0 {
			switch cipher {
			case packet.CipherAES128, packet.CipherAES192, packet.CipherAES256:
				out["cipher"] = fmt.Sprintf("AES-%d", cipher.KeySize()*8)
			default:
				return nil, errMessage
			}
			switch mode {
			case packet.AEADModeOCB:
				out["aead_mode"] = "OCB"
			case packet.AEADModeGCM:
				out["aead_mode"] = "GCM"
			case packet.AEADModeEAX:
				out["aead_mode"] = "EAX"
			default:
				return nil, errMessage
			}
		}
		return out, nil
	}
	return nil, errMessage
}

// Tag 20 always uses a new-format packet header. Its first four body
// octets must be contiguous, including in a partial-length packet.
func ocbCipher(raw []byte) packet.CipherFunction {
	if len(raw) < 2 {
		return 0
	}
	start := 2
	switch {
	case raw[1] == 255:
		start = 6
	case raw[1] >= 192 && raw[1] < 224:
		start = 3
	case raw[1] == 224 || raw[1] == 225:
		return 0
	}
	if len(raw) < start+4 || raw[start] != 1 || raw[start+2] != byte(packet.AEADModeOCB) || raw[start+3] > 16 {
		return 0
	}
	return packet.CipherFunction(raw[start+1])
}
