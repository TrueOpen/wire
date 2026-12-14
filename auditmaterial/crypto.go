// Package auditmaterial is the shared off-chain format of V1 audit material
// (C4): the per-object audit key and its fingerprint, the chunked AES-256-GCM
// envelope the Worker uploads, the bundle container inside it, the five bundle
// checks, and the canonical signing digest of SignedMaterialReceiptV1.
//
// The Worker (Cortex) produces the envelope; the Task Builder (Nexus) checks it
// before it signs a receipt and again when a Verifier reports the material
// unusable; Verifiers check it after download. All three must agree byte for
// byte, which is why the format lives here and not in either service.
//
// Nothing in this package is consensus code: the chain only ever compares the
// key fingerprint and the bundle hash as opaque bytes.
package auditmaterial

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// DomainKeyFingerprintV1 prefixes the per-object key fingerprint:
	//   SHA256("TRUEOPEN_C4_AUDIT_KEY_FP_V1" || chain_id || task_id || K_obj || IV_0)
	// The preimage is a plain concatenation as the C4 design writes it; it is
	// unambiguous because chain_id is the only variable-length part and every
	// later part has a fixed length (32 + 32 + 12 bytes).
	DomainKeyFingerprintV1 = "TRUEOPEN_C4_AUDIT_KEY_FP_V1"
	// DomainAEADV1 prefixes the additional data of every envelope chunk:
	//   "TRUEOPEN_C4_AEAD_V1" || chain_id || task_id || uint32_be(chunk_index)
	DomainAEADV1 = "TRUEOPEN_C4_AEAD_V1"

	// KeySize is the AES-256 key length.
	KeySize = 32
	// IVSize is the GCM nonce length.
	IVSize = 12
	// TagSize is the GCM authentication tag length.
	TagSize = 16
	// ChunkPlainSize is the plaintext length of every chunk except the last.
	ChunkPlainSize = 4 << 20
	// ChunkCipherSize is the ciphertext length of a full chunk.
	ChunkCipherSize = ChunkPlainSize + TagSize
	// MaxEnvelopeBytes bounds an envelope (1 GiB); profiles cap bundles far
	// below this.
	MaxEnvelopeBytes = 1 << 30
)

// ErrEnvelopeSize means the ciphertext length cannot be a valid envelope.
var ErrEnvelopeSize = errors.New("auditmaterial: envelope size is not a valid chunk layout")

// ChunkError reports the first chunk whose authentication tag failed.
type ChunkError struct{ Index uint32 }

func (e *ChunkError) Error() string {
	return fmt.Sprintf("auditmaterial: chunk %d failed authentication", e.Index)
}

// Key is one per-object audit key (K_obj, IV_0).
type Key struct {
	K  [KeySize]byte
	IV [IVSize]byte
}

// NewKey draws a fresh key from crypto/rand.
func NewKey() (Key, error) {
	var key Key
	if _, err := io.ReadFull(rand.Reader, key.K[:]); err != nil {
		return Key{}, err
	}
	if _, err := io.ReadFull(rand.Reader, key.IV[:]); err != nil {
		return Key{}, err
	}
	return key, nil
}

// Bytes returns K || IV (44 bytes). The caller owns and must zero the copy.
func (k *Key) Bytes() []byte {
	out := make([]byte, 0, KeySize+IVSize)
	out = append(out, k.K[:]...)
	return append(out, k.IV[:]...)
}

// KeyFromBytes parses K || IV.
func KeyFromBytes(raw []byte) (Key, error) {
	if len(raw) != KeySize+IVSize {
		return Key{}, fmt.Errorf("auditmaterial: key must be %d bytes", KeySize+IVSize)
	}
	var key Key
	copy(key.K[:], raw[:KeySize])
	copy(key.IV[:], raw[KeySize:])
	return key, nil
}

// Zero overwrites the key in place.
func (k *Key) Zero() {
	for i := range k.K {
		k.K[i] = 0
	}
	for i := range k.IV {
		k.IV[i] = 0
	}
}

// IsZero reports whether the key was zeroed (or never set).
func (k *Key) IsZero() bool {
	var acc byte
	for _, b := range k.K {
		acc |= b
	}
	for _, b := range k.IV {
		acc |= b
	}
	return acc == 0
}

// Fingerprint is the per-object key fingerprint the receipt signs
// (SignedMaterialReceiptV1.audit_key_fingerprint, field 14).
func Fingerprint(chainID string, taskID [32]byte, key Key) [32]byte {
	h := sha256.New()
	h.Write([]byte(DomainKeyFingerprintV1))
	h.Write([]byte(chainID))
	h.Write(taskID[:])
	h.Write(key.K[:])
	h.Write(key.IV[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ChunkAAD is the additional authenticated data of one chunk.
func ChunkAAD(chainID string, taskID [32]byte, index uint32) []byte {
	out := make([]byte, 0, len(DomainAEADV1)+len(chainID)+32+4)
	out = append(out, DomainAEADV1...)
	out = append(out, chainID...)
	out = append(out, taskID[:]...)
	return binary.BigEndian.AppendUint32(out, index)
}

// ChunkNonce derives the nonce of one chunk: IV_0 with its last four bytes
// XORed with uint32_be(index). The C4 design gives only IV_0; a distinct nonce
// per chunk under one key is required for GCM, and this is the TLS 1.3
// construction. Indices never repeat within an envelope and keys never repeat
// across envelopes.
func ChunkNonce(iv [IVSize]byte, index uint32) [IVSize]byte {
	nonce := iv
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], index)
	for i := 0; i < 4; i++ {
		nonce[IVSize-4+i] ^= idx[i]
	}
	return nonce
}

// CiphertextSize is the envelope length of a plaintext of n bytes. An empty
// plaintext is one empty chunk (TagSize bytes).
func CiphertextSize(n uint64) (uint64, error) {
	chunks := n / ChunkPlainSize
	if n%ChunkPlainSize != 0 || n == 0 {
		chunks++
	}
	total := n + chunks*TagSize
	if total > MaxEnvelopeBytes {
		return 0, ErrEnvelopeSize
	}
	return total, nil
}

// ChunkCount validates an envelope length and returns its chunk count.
func ChunkCount(cipherSize uint64) (uint32, error) {
	if cipherSize < TagSize || cipherSize > MaxEnvelopeBytes {
		return 0, ErrEnvelopeSize
	}
	chunks := cipherSize / ChunkCipherSize
	rest := cipherSize % ChunkCipherSize
	if rest != 0 {
		if rest < TagSize {
			return 0, ErrEnvelopeSize
		}
		chunks++
	}
	// A trailing full chunk is the last chunk; an envelope whose length is an
	// exact multiple of ChunkCipherSize is valid (plaintext multiple of 4 MiB).
	return uint32(chunks), nil
}

func newGCM(key Key) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key.K[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts a whole plaintext into an envelope.
func Seal(chainID string, taskID [32]byte, key Key, plaintext []byte) ([]byte, error) {
	size, err := CiphertextSize(uint64(len(plaintext)))
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, size)
	index := uint32(0)
	for {
		n := min(len(plaintext), ChunkPlainSize)
		nonce := ChunkNonce(key.IV, index)
		out = aead.Seal(out, nonce[:], plaintext[:n], ChunkAAD(chainID, taskID, index))
		plaintext = plaintext[n:]
		index++
		if len(plaintext) == 0 {
			break
		}
	}
	return out, nil
}

// Open decrypts and authenticates a whole envelope. A tag failure returns a
// *ChunkError naming the first failing chunk; no plaintext is returned then.
func Open(chainID string, taskID [32]byte, key Key, envelope []byte) ([]byte, error) {
	chunks, err := ChunkCount(uint64(len(envelope)))
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(envelope)-int(chunks)*TagSize)
	for index := uint32(0); index < chunks; index++ {
		n := min(len(envelope), ChunkCipherSize)
		nonce := ChunkNonce(key.IV, index)
		out, err = aead.Open(out, nonce[:], envelope[:n], ChunkAAD(chainID, taskID, index))
		if err != nil {
			zeroBytes(out)
			return nil, &ChunkError{Index: index}
		}
		envelope = envelope[n:]
	}
	return out, nil
}

// OpenFirstChunk authenticates only the first chunk of an envelope. Nexus uses
// it to accept a key fetched back from the Worker after a restart (C4 §1.2
// 第 2 条) without reading the whole object.
func OpenFirstChunk(chainID string, taskID [32]byte, key Key, firstChunk []byte) error {
	aead, err := newGCM(key)
	if err != nil {
		return err
	}
	if len(firstChunk) < TagSize || len(firstChunk) > ChunkCipherSize {
		return ErrEnvelopeSize
	}
	nonce := ChunkNonce(key.IV, 0)
	plain, err := aead.Open(nil, nonce[:], firstChunk, ChunkAAD(chainID, taskID, 0))
	zeroBytes(plain)
	if err != nil {
		return &ChunkError{Index: 0}
	}
	return nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ZeroBytes overwrites a buffer in place (plaintext, key copies).
func ZeroBytes(b []byte) { zeroBytes(b) }
