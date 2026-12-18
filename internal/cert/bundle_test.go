package cert

import (
	"bytes"
	"testing"
)

func TestParseBundle(t *testing.T) {
	a := generate(t, "gnupg")
	b := generate(t, "pqc-hybrid")
	first, second := publicBytes(t, a), publicBytes(t, b)
	both := bytes.Join([][]byte{first, second}, nil)
	keys, err := ParseBundle(both, false)
	check(t, err)
	if len(keys) != 2 || !bytes.Equal(keys[0].Binary, first) || !bytes.Equal(keys[1].Binary, second) {
		t.Fatal("packet boundary changed")
	}
	secret, err := Serialize(a, true)
	check(t, err)
	armorA, err := Armor(a)
	check(t, err)
	armorB, err := Armor(b)
	check(t, err)
	if _, err = ParseBundle([]byte(armorA+"\n"+armorB), true); err == nil {
		t.Fatal("accepted multiple armored blocks")
	}
	for name, raw := range map[string][]byte{
		"empty":           nil,
		"secret":          bytes.Join([][]byte{first, secret}, nil),
		"duplicate":       bytes.Repeat(first, 2),
		"prefix":          append([]byte{0xcd, 0}, first...),
		"suffix":          append(both, 0),
		"truncated":       both[:len(both)-1],
		"armor as binary": []byte(armorA),
		"oversized":       make([]byte, 8<<20+1),
	} {
		if keys, err := ParseBundle(raw, false); err == nil || len(keys) != 0 {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestBundleCount(t *testing.T) {
	var binary bytes.Buffer
	for i := 0; i < 51; i++ {
		binary.Write(publicBytes(t, generate(t, "gnupg")))
		if i == 49 {
			if keys, err := ParseBundle(binary.Bytes(), false); err != nil || len(keys) != 50 {
				t.Fatal("50 entries should fit", err)
			}
		}
	}
	if _, err := ParseBundle(binary.Bytes(), false); err == nil {
		t.Fatal("accepted 51 entries")
	}
}
