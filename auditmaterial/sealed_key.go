package auditmaterial

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// DomainSealedKeyV1 separates the key derivation of SealKeyForBuilder.
	DomainSealedKeyV1 = "TRUEOPEN_C4_SEALED_AUDIT_KEY_V1"
	// SealedKeyVersion is the first byte of a sealed key.
	SealedKeyVersion = 1
	// SealedKeySize is version || ephemeral public key (33) || sealed 44-byte
	// key with its 16-byte tag.
	SealedKeySize = 1 + 33 + KeySize + IVSize + 16
)

// SealedKeyBinding names the one transfer a sealed key is good for. Every
// field is authenticated: a sealed key opened under another binding fails.
type SealedKeyBinding struct {
	ChainID    string
	TaskID     [32]byte
	BundleHash [32]byte
	// Source hands the key out, Recipient receives it (operator addresses).
	Source, Recipient string
}

func (b SealedKeyBinding) digest(ephemeralPub, recipientPub []byte) [32]byte {
	var pre []byte
	for _, field := range [][]byte{[]byte(DomainSealedKeyV1), []byte(b.ChainID), b.TaskID[:], b.BundleHash[:],
		[]byte(b.Source), []byte(b.Recipient), ephemeralPub, recipientPub} {
		pre = binary.BigEndian.AppendUint64(pre, uint64(len(field)))
		pre = append(pre, field...)
	}
	return sha256.Sum256(pre)
}

// sealedKeyAEAD derives the one-time AES-256-GCM key of a transfer:
//
//	HKDF-SHA256(ikm = x(ECDH), salt = DomainSealedKeyV1, info = binding digest)
//
// where the binding digest is SHA-256 over the length-prefixed domain, chain
// id, task id, bundle hash, source, recipient and both public keys. The key is
// fresh for every ephemeral key, so the nonce is all zero.
func sealedKeyAEAD(priv *secp256k1.PrivateKey, peer *secp256k1.PublicKey, info [32]byte) (cipher.AEAD, error) {
	shared := secp256k1.GenerateSharedSecret(priv, peer)
	defer zeroBytes(shared)
	key, err := hkdf.Key(sha256.New, shared, []byte(DomainSealedKeyV1), string(info[:]), 32)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealKeyForBuilder encrypts an audit key to the compressed secp256k1 service
// public key the chain registers for the recipient Task Builder. The caller
// checks that registration; this function checks nothing about it.
func SealKeyForBuilder(recipientPub []byte, b SealedKeyBinding, key Key) ([]byte, error) {
	ephemeral, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("auditmaterial: ephemeral key: %w", err)
	}
	defer ephemeral.Zero()
	return sealKeyWithEphemeral(ephemeral, recipientPub, b, key)
}

func sealKeyWithEphemeral(ephemeral *secp256k1.PrivateKey, recipientPub []byte, b SealedKeyBinding, key Key) ([]byte, error) {
	if key.IsZero() {
		return nil, errors.New("auditmaterial: refusing to seal an empty audit key")
	}
	if len(recipientPub) != 33 {
		return nil, errors.New("auditmaterial: the recipient key is not a compressed secp256k1 key")
	}
	peer, err := secp256k1.ParsePubKey(recipientPub)
	if err != nil {
		return nil, fmt.Errorf("auditmaterial: recipient key: %w", err)
	}
	pub := ephemeral.PubKey().SerializeCompressed()
	info := b.digest(pub, recipientPub)
	aead, err := sealedKeyAEAD(ephemeral, peer, info)
	if err != nil {
		return nil, err
	}
	plain := key.Bytes()
	defer zeroBytes(plain)
	out := append([]byte{SealedKeyVersion}, pub...)
	return aead.Seal(out, make([]byte, aead.NonceSize()), plain, info[:]), nil
}

// OpenSealedKey opens a key SealKeyForBuilder sealed to priv under the same
// binding. The caller still compares the key's fingerprint with the chain's.
func OpenSealedKey(priv *secp256k1.PrivateKey, b SealedKeyBinding, sealed []byte) (Key, error) {
	if priv == nil || priv.Key.IsZero() {
		return Key{}, errors.New("auditmaterial: no recipient private key")
	}
	if len(sealed) != SealedKeySize || sealed[0] != SealedKeyVersion {
		return Key{}, errors.New("auditmaterial: not a sealed audit key of this version")
	}
	pub := sealed[1:34]
	peer, err := secp256k1.ParsePubKey(pub)
	if err != nil {
		return Key{}, fmt.Errorf("auditmaterial: ephemeral key: %w", err)
	}
	info := b.digest(pub, priv.PubKey().SerializeCompressed())
	aead, err := sealedKeyAEAD(priv, peer, info)
	if err != nil {
		return Key{}, err
	}
	plain, err := aead.Open(nil, make([]byte, aead.NonceSize()), sealed[34:], info[:])
	if err != nil {
		return Key{}, errors.New("auditmaterial: the sealed audit key does not open under this binding")
	}
	defer zeroBytes(plain)
	return KeyFromBytes(plain)
}
