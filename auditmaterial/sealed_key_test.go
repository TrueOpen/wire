package auditmaterial

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testSealed(t *testing.T) (*secp256k1.PrivateKey, SealedKeyBinding, Key, []byte) {
	t.Helper()
	recipient := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{0x11}, 32))
	ephemeral := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{0x22}, 32))
	b := SealedKeyBinding{ChainID: "trueopen-1", Source: "trueopen1source", Recipient: "trueopen1recipient"}
	copy(b.TaskID[:], bytes.Repeat([]byte{0x33}, 32))
	copy(b.BundleHash[:], bytes.Repeat([]byte{0x44}, 32))
	var key Key
	copy(key.K[:], bytes.Repeat([]byte{0x55}, 32))
	copy(key.IV[:], bytes.Repeat([]byte{0x66}, 12))
	sealed, err := sealKeyWithEphemeral(ephemeral, recipient.PubKey().SerializeCompressed(), b, key)
	if err != nil {
		t.Fatal(err)
	}
	return recipient, b, key, sealed
}

// sealedKeyVectorHex pins the format for other implementations of
// OpenSealedKey (the inputs are those of testSealed); an
// independent Python implementation produced the same bytes.
const sealedKeyVectorHex = "0102466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f2759f70273110c782b9ff51cb679f0cc36e8ae625afe0fc12d3d43bfd1e6c6cc6faaa3552684db34fc69f6e8a11466c014d315fae2e5a518fc90dc5331"

func TestSealedKeyVector(t *testing.T) {
	_, _, _, sealed := testSealed(t)
	if got := hex.EncodeToString(sealed); got != sealedKeyVectorHex {
		t.Fatalf("sealed key format changed: %s", got)
	}
}

func TestSealedKeyOpensOnlyUnderItsBindingAndRecipient(t *testing.T) {
	recipient, b, key, _ := testSealed(t)
	sealed, err := SealKeyForBuilder(recipient.PubKey().SerializeCompressed(), b, key)
	if err != nil || len(sealed) != SealedKeySize {
		t.Fatalf("%d bytes, %v", len(sealed), err)
	}
	if got, err := OpenSealedKey(recipient, b, sealed); err != nil || got != key {
		t.Fatalf("open: %v", err)
	}
	if bytes.Contains(sealed, key.K[:]) {
		t.Fatal("the key is in clear")
	}
	other := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{0x12}, 32))
	if _, err := OpenSealedKey(other, b, sealed); err == nil {
		t.Fatal("another recipient opened the key")
	}
	for name, change := range map[string]func(*SealedKeyBinding){
		"chain":     func(b *SealedKeyBinding) { b.ChainID += "x" },
		"task":      func(b *SealedKeyBinding) { b.TaskID[0] ^= 1 },
		"bundle":    func(b *SealedKeyBinding) { b.BundleHash[0] ^= 1 },
		"source":    func(b *SealedKeyBinding) { b.Source += "x" },
		"recipient": func(b *SealedKeyBinding) { b.Recipient += "x" },
	} {
		changed := b
		change(&changed)
		if _, err := OpenSealedKey(recipient, changed, sealed); err == nil {
			t.Errorf("opened under another %s", name)
		}
	}
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1
		if _, err := OpenSealedKey(recipient, b, bad); err == nil {
			t.Fatalf("byte %d is not authenticated", i)
		}
	}
	if _, err := OpenSealedKey(recipient, b, sealed[:len(sealed)-1]); err == nil {
		t.Fatal("a truncated key opened")
	}
	if _, err := OpenSealedKey(nil, b, sealed); err == nil {
		t.Fatal("opened without a private key")
	}
	if _, err := SealKeyForBuilder(recipient.PubKey().SerializeUncompressed(), b, key); err == nil {
		t.Fatal("sealed to an uncompressed key")
	}
	if _, err := SealKeyForBuilder(recipient.PubKey().SerializeCompressed(), b, Key{}); err == nil {
		t.Fatal("sealed an empty key")
	}
}
