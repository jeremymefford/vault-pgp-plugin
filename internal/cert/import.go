package cert

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

var errInvalid = errors.New("expected a single complete OpenPGP certificate")
var errCost = errors.New("secret key protection exceeds import limits or uses unsupported S2K")

// Parse validates the entire transferable key before unlocking any secret material.
func Parse(raw []byte, secret bool, passphrase []byte) (entity *pgp.Entity, err error) {
	return parse(raw, secret, passphrase, standard)
}

// ParseProtected requires all secret components to be encrypted on import.
func ParseProtected(raw, passphrase []byte) (*pgp.Entity, error) {
	if len(passphrase) == 0 {
		return nil, errInvalid
	}
	return parse(raw, true, passphrase, protected)
}

// CheckProtectedExport verifies a complete, encrypted, armored export and its
// primary fingerprint without unlocking any private material on the client.
func CheckProtectedExport(armored, expectedFingerprint string) error {
	pin, err := hex.DecodeString(expectedFingerprint)
	if err != nil || len(pin) == 0 || len(armored) == 0 || len(armored) > 2<<20 || armored[0] != '-' {
		return errInvalid
	}
	e, err := parse([]byte(armored), true, nil, protectedExport)
	if err != nil || !bytes.Equal(pin, e.PrimaryKey.Fingerprint) {
		return errInvalid
	}
	return nil
}

// ParseSubkeys accepts only a GnuPG v4 dummy primary followed by one or
// more real, passphrase-protected secret subkeys.
func ParseSubkeys(raw, passphrase []byte) (*pgp.Entity, error) {
	if len(passphrase) == 0 {
		return nil, errInvalid
	}
	return parse(raw, true, passphrase, offline)
}

type importMode uint8

const (
	standard importMode = iota
	protected
	protectedExport
	offline
)

func parse(raw []byte, secret bool, passphrase []byte, mode importMode) (entity *pgp.Entity, err error) {
	// Treat malformed inputs that panic inside the packet decoder as bad requests.
	defer func() {
		if recover() != nil {
			entity = nil
			err = errInvalid
		}
	}()
	if len(raw) == 0 || len(raw) > 2<<20 || len(passphrase) > 4096 {
		return nil, errInvalid
	}
	if raw[0]&128 == 0 {
		kind := pgp.PublicKeyType
		if secret {
			kind = pgp.PrivateKeyType
		}
		raw, err = decodeArmor(raw, kind)
		if err != nil {
			return nil, err
		}
	}
	before, err := inventory(raw, secret)
	if err != nil {
		return nil, err
	}
	e, err := Load(raw)
	if err != nil {
		return nil, errInvalid
	}
	if _, err = Profile(e); err != nil {
		return nil, err
	}
	encoded, err := Serialize(e, secret)
	if err != nil {
		return nil, errInvalid
	}
	after, err := inventory(encoded, secret)
	if err != nil || !maps.Equal(before, after) {
		return nil, errInvalid
	}
	if err = verify(e); err != nil {
		return nil, err
	}
	if secret {
		if e.PrivateKey == nil || e.PrivateKey.Dummy() != (mode == offline) {
			return nil, errInvalid
		}
		if mode == offline && len(e.Subkeys) == 0 {
			return nil, errInvalid
		}
		if mode != standard {
			if mode != offline && !e.PrivateKey.Encrypted {
				return nil, errInvalid
			}
			for _, sub := range e.Subkeys {
				if sub.PrivateKey == nil || sub.PrivateKey.Dummy() || !sub.PrivateKey.Encrypted {
					return nil, errInvalid
				}
			}
		}
		if mode == protectedExport {
			return e, nil
		}
		if err = e.DecryptPrivateKeys(passphrase); err != nil {
			return nil, errors.New("cannot unlock secret key")
		}
	}
	return e, nil
}

// The armor reader accepts leading garbage and stops at a checksum. Require
// exact delimiters and a single continuous base64 body instead.
func decodeArmor(raw []byte, kind string) ([]byte, error) {
	data := bytes.ReplaceAll(bytes.TrimSpace(raw), []byte("\r\n"), []byte("\n"))
	begin, end := []byte("-----BEGIN "+kind+"-----\n"), []byte("\n-----END "+kind+"-----")
	if !bytes.HasPrefix(data, begin) || !bytes.HasSuffix(data, end) {
		return nil, errInvalid
	}
	data = bytes.TrimSuffix(bytes.TrimPrefix(data, begin), end)
	for {
		line, rest, ok := bytes.Cut(data, []byte("\n"))
		if !ok {
			return nil, errInvalid
		}
		data = rest
		if len(line) == 0 {
			break
		}
		if !bytes.Contains(line, []byte(": ")) {
			return nil, errInvalid
		}
	}
	// Optional legacy CRC line, ignored per RFC 9580.
	if i := bytes.LastIndexByte(data, '\n'); i >= 0 && len(data)-i == 6 && data[i+1] == '=' {
		if _, err := base64.StdEncoding.DecodeString(string(data[i+2:])); err != nil {
			return nil, errInvalid
		}
		data = data[:i]
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(data))
	if err != nil {
		return nil, errInvalid
	}
	return decoded, nil
}

type digest struct {
	tag  byte
	hash [32]byte
}

// go-crypto can skip packets and reorders identities during serialization.
// Compare packet bodies as multisets, independent of packet header encoding.
func inventory(raw []byte, secret bool) (map[digest]int, error) {
	r := bytes.NewReader(raw)
	packets := packet.NewOpaqueReader(r)
	result := make(map[digest]int)
	primary, sub := byte(6), byte(14)
	if secret {
		primary, sub = 5, 7
	}
	// Count work per packet even when salts are shared. Allow 16 keys
	// protected with 3 passes of 64 MiB, keeping peak Argon2 memory capped.
	budget := int64(protectionBudget)
	for i := 0; r.Len() > 0; i++ {
		op, err := packets.Next()
		if err != nil || i >= 128 || (i == 0) != (op.Tag == primary) {
			return nil, errInvalid
		}
		body := op.Contents
		switch op.Tag {
		case primary, sub:
			if len(body) < 7 || (body[0] != 4 && body[0] != 6) {
				return nil, errInvalid
			}
			alg := packet.PublicKeyAlgorithm(body[5])
			allowed := false
			for _, s := range suites {
				if int(body[0]) == s.version && (alg == s.sign || op.Tag == sub && alg == s.encrypt) {
					allowed = true
					break
				}
			}
			if !allowed {
				return nil, errInvalid
			}
			if alg == packet.PubKeyAlgoRSA && (len(body) < 8 || binary.BigEndian.Uint16(body[6:]) > 4096) {
				return nil, errInvalid
			}
			if secret {
				cost, err := protectionCost(op)
				if err != nil {
					return nil, err
				}
				budget -= cost
				if budget < 0 {
					return nil, errCost
				}
			}
		case 2, 13: // signature, user ID
		default:
			return nil, errInvalid
		}
		result[digest{op.Tag, sha256.Sum256(body)}]++
	}
	return result, nil
}

// Bound both the per-key Argon2 allocation and total work for all encrypted
// packets. S2K parameters are private in go-crypto. Locate them using the
// length of the public portion of the secret key (RFC 9580 section 5.5.3).
func protectionCost(op *packet.OpaquePacket) (int64, error) {
	p, err := op.Parse()
	if err != nil {
		return 0, errInvalid
	}
	var b bytes.Buffer
	if err = p.(*packet.PrivateKey).PublicKey.Serialize(&b); err != nil {
		return 0, errInvalid
	}
	pub, err := packet.NewOpaqueReader(&b).Next()
	if err != nil || !bytes.HasPrefix(op.Contents, pub.Contents) {
		return 0, errInvalid
	}
	body := op.Contents[len(pub.Contents):]
	if len(body) == 0 {
		return 0, errInvalid
	}
	// GnuPG --export-secret-subkeys emits GNU dummy mode 1 with no
	// cipher, hash or private key bytes. The caller checks the import mode.
	if p.(*packet.PrivateKey).Dummy() {
		if op.Tag == 5 && op.Contents[0] == 4 && (body[0] == 254 || body[0] == 255) && bytes.Equal(body[1:], []byte{0, 101, 0, 'G', 'N', 'U', 1}) {
			return 0, nil
		}
		return 0, errInvalid
	}
	offset := 2 // usage, cipher
	switch packet.S2KType(body[0]) {
	case packet.S2KNON:
		return 0, nil
	case packet.S2KAEAD:
		offset++
	case packet.S2KSHA1:
	default:
		return 0, errCost
	}
	if op.Contents[0] == 6 {
		offset += 2 // optional fields length and S2K length
	}
	if len(body) <= offset {
		return 0, errInvalid
	}
	return s2kCost(body[offset:])
}

func s2kCost(s []byte) (int64, error) {
	if len(s) >= 11 && s[0] == 3 {
		count := s[10]
		return int64(16+(count&15)) << (6 + (count >> 4)), nil
	}
	if len(s) >= 20 && s[0] == 4 {
		passes, lanes, exp := s[17], s[18], s[19]
		if passes > 0 && passes <= 4 && lanes > 0 && lanes <= 8 && exp <= 16 && 1<<exp >= 8*int(lanes) {
			return int64(passes) << (exp + 10), nil
		}
	}
	return 0, errCost
}

func verify(e *pgp.Entity) error {
	key := e.PrimaryKey
	for _, sig := range e.DirectSignatures {
		if err := key.VerifyDirectKeySignature(sig.Packet); err != nil {
			return errInvalid
		}
	}
	for _, sig := range e.Revocations {
		if err := key.VerifyRevocationSignature(sig.Packet); err != nil {
			return errInvalid
		}
	}
	for _, id := range e.Identities {
		if len(id.SelfCertifications) == 0 || len(id.OtherCertifications) != 0 {
			return errInvalid
		}
		for _, group := range [][]*packet.VerifiableSignature{id.SelfCertifications, id.Revocations} {
			for _, sig := range group {
				if err := key.VerifyUserIdSignature(id.Name, key, sig.Packet); err != nil {
					return errInvalid
				}
			}
		}
		if _, err := id.LatestValidSelfCertification(time.Time{}, nil); err != nil {
			return errInvalid
		}
	}
	for _, sub := range e.Subkeys {
		for _, sig := range sub.Bindings {
			if err := key.VerifyKeySignature(sub.PublicKey, sig.Packet); err != nil {
				return errInvalid
			}
		}
		for _, sig := range sub.Revocations {
			if err := key.VerifySubkeyRevocationSignature(sig.Packet, sub.PublicKey); err != nil {
				return errInvalid
			}
		}
		if _, err := sub.LatestValidBindingSignature(time.Time{}, nil); err != nil {
			return errInvalid
		}
	}
	_, err := e.PrimarySelfSignature(time.Time{}, nil)
	return err
}
