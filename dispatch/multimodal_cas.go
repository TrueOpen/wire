package dispatch

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"strings"
	"unicode/utf8"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/hkdf"
)

// Canonical TVP2 asymmetric MediaCAS envelope constants and parameters.
const (
	TVP2EnvelopeMagic                     = "TVP2"
	TVP2AlgECDHSecp256k1AES256GCM         = byte(1)
	TVP2AlgECDHSecp256k1ChunkedAES256GCM  = byte(2)
	TVP2SaltPrefix                        = "TRUEOPEN_CAS_TVP2_SALT_V1"
	TVP2KeyInfoPrefix                     = "TRUEOPEN_CAS_TVP2_KEY_V1:"
	TVP2AADPrefix                         = "TRUEOPEN_CAS_V2:"
	TVP2DefaultChunkBytes                 = 4 * 1024 * 1024
	TVP2MaxChunkBytes                     = 16 * 1024 * 1024
	TVP2HeaderBytes                       = 4 + 1 + 33 + 12 // magic(4) + alg(1) + ephemPub(33) + nonce(12)
	TVP2GCMTagBytes                       = 16
	TVP2ChunkFrameHeaderBytes             = 4 + 1 // u32_be(plainChunkLen) + u8(isFinal)
)

// Exported TVP2 stream opening sentinel errors so callers (such as cortex casclient) can
// deterministically distinguish retryable transport/truncation faults from AEAD/key authentication
// failures, plaintext SHA-256 mismatches, and local output-writer errors without string matching.
var (
	ErrTVP2TransportRead        = errors.New("tvp2: stream transport read or truncation error")
	ErrTVP2AuthenticationFailed = errors.New("tvp2: envelope header or AEAD authentication failed")
	ErrTVP2PlainSHA256Mismatch  = errors.New("tvp2: decrypted plaintext sha256 mismatch")
	ErrTVP2OutputWrite          = errors.New("tvp2: output writer error")
)

// Canonical IVC4 / ASR1 RFC 6962 Merkle tree prefixes and leaf types.
const (
	IVC1TreeTag = "IVC1"
	IVC4TreeTag = "IVC4"
	AUD1TreeTag = "AUD1"
	ASR1TreeTag = "ASR1"

	IVC4LeafTypeDen         = byte(1)
	IVC4LeafTypeZLat        = byte(2)
	IVC4LeafTypeChunkFrames = byte(3)
	IVC4LeafTypeFile        = byte(4)

	ASR1LeafTypeHead  = byte(1)
	ASR1LeafTypeChunk = byte(2)
	ASR1LeafTypeFile  = byte(4)

	DefaultIVC4BLat uint64 = 2
)

func validateCompressedPub33(label string, pub []byte) (*secp256k1.PublicKey, error) {
	if len(pub) != 33 || (pub[0] != 0x02 && pub[0] != 0x03) {
		return nil, fmt.Errorf("%s must be 33-byte compressed secp256k1 pubkey", label)
	}
	parsed, err := secp256k1.ParsePubKey(pub)
	if err != nil {
		return nil, fmt.Errorf("parse %s secp256k1 pubkey: %w", label, err)
	}
	return parsed, nil
}

// ComputeTVP2ECDHSharedX32 computes the 32-byte big-endian affine X coordinate of
// sk * peerPubCompressed on secp256k1, rejecting invalid curve points and infinity.
func ComputeTVP2ECDHSharedX32(priv *secp256k1.PrivateKey, peerPubCompressed []byte) ([32]byte, error) {
	var x32 [32]byte
	if priv == nil || priv.Key.IsZero() {
		return x32, errors.New("tvp2: nil or zero secp256k1 private key")
	}
	peerPub, err := validateCompressedPub33("tvp2 peer", peerPubCompressed)
	if err != nil {
		return x32, err
	}
	sharedPt, err := scalarMultPoint(&priv.Key, peerPub)
	if err != nil {
		return x32, err
	}
	comp := sharedPt.SerializeCompressed()
	copy(x32[:], comp[1:33])
	return x32, nil
}

// DeriveTVP2Salt computes the canonical 32-byte HKDF salt for TVP2:
//
//	SHA-256("TRUEOPEN_CAS_TVP2_SALT_V1" || ephemPub33 || recipientPub33)
func DeriveTVP2Salt(ephemPubCompressed, recipientPubCompressed []byte) ([32]byte, error) {
	var zero [32]byte
	if _, err := validateCompressedPub33("tvp2 ephemeral", ephemPubCompressed); err != nil {
		return zero, err
	}
	if _, err := validateCompressedPub33("tvp2 recipient", recipientPubCompressed); err != nil {
		return zero, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(TVP2SaltPrefix))
	_, _ = h.Write(ephemPubCompressed)
	_, _ = h.Write(recipientPubCompressed)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// CanonicalTVP2KeyInfo returns the HKDF info string bytes for TVP2 key expansion:
//
//	"TRUEOPEN_CAS_TVP2_KEY_V1:<kind>:<64-lower-hex-plain-sha256>"
func CanonicalTVP2KeyInfo(kind string, plainSHA256 [32]byte) []byte {
	normKind := strings.ToLower(strings.TrimSpace(kind))
	return []byte(TVP2KeyInfoPrefix + normKind + ":" + hex.EncodeToString(plainSHA256[:]))
}

// CanonicalTVP2AAD returns the canonical base AEAD Associated Data for TVP2 envelopes:
//
//	"TRUEOPEN_CAS_V2:<kind>:<64-lower-hex-plain-sha256>" || ephemPub33 || recipientPub33
func CanonicalTVP2AAD(kind string, plainSHA256 [32]byte, ephemPubCompressed, recipientPubCompressed []byte) []byte {
	normKind := strings.ToLower(strings.TrimSpace(kind))
	prefix := TVP2AADPrefix + normKind + ":" + hex.EncodeToString(plainSHA256[:])
	out := make([]byte, 0, len(prefix)+len(ephemPubCompressed)+len(recipientPubCompressed))
	out = append(out, []byte(prefix)...)
	out = append(out, ephemPubCompressed...)
	out = append(out, recipientPubCompressed...)
	return out
}

// DeriveTVP2SharedKey derives the 32-byte AES-256-GCM key and 32-byte HKDF salt from
// sharedX32, kind, plainSHA256, ephemPubCompressed, and recipientPubCompressed.
func DeriveTVP2SharedKey(
	sharedX32 [32]byte,
	kind string,
	plainSHA256 [32]byte,
	ephemPubCompressed, recipientPubCompressed []byte,
) (key [32]byte, salt [32]byte, err error) {
	if strings.TrimSpace(kind) == "" {
		return key, salt, errors.New("tvp2: kind must not be empty")
	}
	salt, err = DeriveTVP2Salt(ephemPubCompressed, recipientPubCompressed)
	if err != nil {
		return key, salt, err
	}
	info := CanonicalTVP2KeyInfo(kind, plainSHA256)
	r := hkdf.New(sha256.New, sharedX32[:], salt[:], info)
	if _, err := io.ReadFull(r, key[:]); err != nil {
		return key, salt, err
	}
	return key, salt, nil
}

// DeriveTVP2ChunkNonce derives the per-chunk 12-byte AES-256-GCM nonce for TVP2 alg=0x02:
//
//	nonce[0..2]  = baseNonce[0..2]
//	nonce[3..10] = baseNonce[3..10] XOR uint64_be(chunkIdx)
//	nonce[11]    = baseNonce[11]    XOR uint8(isFinal)
func DeriveTVP2ChunkNonce(baseNonce [12]byte, chunkIdx uint64, isFinal bool) [12]byte {
	out := baseNonce
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], chunkIdx)
	for i := 0; i < 8; i++ {
		out[3+i] ^= idxBytes[i]
	}
	if isFinal {
		out[11] ^= 0x01
	}
	return out
}

// DeriveTVP2ChunkAAD derives the per-chunk AEAD Associated Data for TVP2 alg=0x02:
//
//	baseAAD || uint64_be(chunkIdx) || uint8(isFinal)
func DeriveTVP2ChunkAAD(baseAAD []byte, chunkIdx uint64, isFinal bool) []byte {
	out := make([]byte, 0, len(baseAAD)+9)
	out = append(out, baseAAD...)
	out = binary.BigEndian.AppendUint64(out, chunkIdx)
	if isFinal {
		out = append(out, 0x01)
	} else {
		out = append(out, 0x00)
	}
	return out
}

func newAES256GCM(key [32]byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// SealTVP2EnvelopeWithEphemeral deterministically encrypts plaintext into a single-shot
// TVP2 alg=0x01 envelope using the caller-supplied ephemeral key and 12-byte nonce:
//
//	"TVP2" (4B) || 0x01 (1B) || ephemPub33 (33B) || nonce12 (12B) || ciphertext || gcmTag16 (16B)
func SealTVP2EnvelopeWithEphemeral(
	ephemPriv *secp256k1.PrivateKey,
	nonce [12]byte,
	recipientPubCompressed []byte,
	kind string,
	plaintext []byte,
) ([]byte, [32]byte, error) {
	plainSHA := sha256.Sum256(plaintext)
	sharedX32, err := ComputeTVP2ECDHSharedX32(ephemPriv, recipientPubCompressed)
	if err != nil {
		return nil, plainSHA, err
	}
	defer clear(sharedX32[:])

	ephemPub := ephemPriv.PubKey().SerializeCompressed()
	key, _, err := DeriveTVP2SharedKey(sharedX32, kind, plainSHA, ephemPub, recipientPubCompressed)
	if err != nil {
		return nil, plainSHA, err
	}
	defer clear(key[:])

	aead, err := newAES256GCM(key)
	if err != nil {
		return nil, plainSHA, err
	}
	aad := CanonicalTVP2AAD(kind, plainSHA, ephemPub, recipientPubCompressed)
	ct := aead.Seal(nil, nonce[:], plaintext, aad)

	out := make([]byte, 0, TVP2HeaderBytes+len(ct))
	out = append(out, []byte(TVP2EnvelopeMagic)...)
	out = append(out, TVP2AlgECDHSecp256k1AES256GCM)
	out = append(out, ephemPub...)
	out = append(out, nonce[:]...)
	out = append(out, ct...)
	return out, plainSHA, nil
}

// SealTVP2Envelope encrypts plaintext into a single-shot TVP2 alg=0x01 envelope with a
// freshly generated secp256k1 ephemeral keypair and cryptographic random 12-byte nonce.
func SealTVP2Envelope(recipientPubCompressed []byte, kind string, plaintext []byte) ([]byte, [32]byte, error) {
	ephemPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("tvp2: generate ephemeral key: %w", err)
	}
	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, [32]byte{}, fmt.Errorf("tvp2: generate nonce: %w", err)
	}
	return SealTVP2EnvelopeWithEphemeral(ephemPriv, nonce, recipientPubCompressed, kind, plaintext)
}

// SealTVP2StreamWithEphemeral encrypts an arbitrary-sized stream r into w using the memory-bounded
// TVP2 alg=0x02 chunked streaming format (<= chunkBytes per frame, default 4 MiB):
//
//	Header (50B): "TVP2" (4B) || 0x02 (1B) || ephemPub33 (33B) || baseNonce12 (12B)
//	Frames      : u32_be(plainChunkLen) (4B) || u8(isFinal) (1B) || ciphertext || gcmTag16 (16B)
//
// Before emitting the terminal (isFinal=1) frame, it verifies that SHA-256 of the streamed
// plaintext equals plainSHA256 so an inconsistent stream can never finalize.
func SealTVP2StreamWithEphemeral(
	w io.Writer,
	r io.Reader,
	ephemPriv *secp256k1.PrivateKey,
	baseNonce [12]byte,
	recipientPubCompressed []byte,
	kind string,
	plainSHA256 [32]byte,
	chunkBytes int,
) error {
	if w == nil || r == nil {
		return errors.New("tvp2: nil reader or writer")
	}
	if chunkBytes <= 0 {
		chunkBytes = TVP2DefaultChunkBytes
	}
	if chunkBytes > TVP2MaxChunkBytes {
		return fmt.Errorf("tvp2: chunk size %d exceeds max %d", chunkBytes, TVP2MaxChunkBytes)
	}
	sharedX32, err := ComputeTVP2ECDHSharedX32(ephemPriv, recipientPubCompressed)
	if err != nil {
		return err
	}
	defer clear(sharedX32[:])

	ephemPub := ephemPriv.PubKey().SerializeCompressed()
	key, _, err := DeriveTVP2SharedKey(sharedX32, kind, plainSHA256, ephemPub, recipientPubCompressed)
	if err != nil {
		return err
	}
	defer clear(key[:])

	aead, err := newAES256GCM(key)
	if err != nil {
		return err
	}
	baseAAD := CanonicalTVP2AAD(kind, plainSHA256, ephemPub, recipientPubCompressed)

	header := make([]byte, 0, TVP2HeaderBytes)
	header = append(header, []byte(TVP2EnvelopeMagic)...)
	header = append(header, TVP2AlgECDHSecp256k1ChunkedAES256GCM)
	header = append(header, ephemPub...)
	header = append(header, baseNonce[:]...)
	if _, err := w.Write(header); err != nil {
		return err
	}

	// 1-byte lookahead buffer lets us determine isFinal without buffering more than chunkBytes + 1.
	lookahead := make([]byte, chunkBytes+1)
	ctBuf := make([]byte, 0, TVP2ChunkFrameHeaderBytes+chunkBytes+TVP2GCMTagBytes)
	hasher := sha256.New()
	carried := 0
	var chunkIdx uint64

	for {
		n, readErr := io.ReadFull(r, lookahead[carried:])
		total := carried + n
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return readErr
		}

		isFinal := total <= chunkBytes
		var plainChunk []byte
		var nextCarryByte byte
		if isFinal {
			plainChunk = lookahead[:total]
		} else {
			plainChunk = lookahead[:chunkBytes]
			nextCarryByte = lookahead[chunkBytes]
		}

		_, _ = hasher.Write(plainChunk)
		if isFinal {
			var gotSHA [32]byte
			copy(gotSHA[:], hasher.Sum(nil))
			if gotSHA != plainSHA256 {
				return fmt.Errorf("tvp2: streamed plaintext sha256 %x does not match expected %x", gotSHA, plainSHA256)
			}
		}

		chunkNonce := DeriveTVP2ChunkNonce(baseNonce, chunkIdx, isFinal)
		chunkAAD := DeriveTVP2ChunkAAD(baseAAD, chunkIdx, isFinal)

		ctBuf = ctBuf[:0]
		ctBuf = binary.BigEndian.AppendUint32(ctBuf, uint32(len(plainChunk)))
		if isFinal {
			ctBuf = append(ctBuf, 0x01)
		} else {
			ctBuf = append(ctBuf, 0x00)
		}
		ctBuf = aead.Seal(ctBuf, chunkNonce[:], plainChunk, chunkAAD)
		if _, err := w.Write(ctBuf); err != nil {
			return err
		}
		if isFinal {
			return nil
		}
		lookahead[0] = nextCarryByte
		carried = 1
		if chunkIdx == math.MaxUint64 {
			return errors.New("tvp2: chunk index overflow")
		}
		chunkIdx++
	}
}

// SealTVP2Stream encrypts r into w using TVP2 alg=0x02 with a freshly generated ephemeral
// secp256k1 keypair and cryptographic random 12-byte base nonce.
func SealTVP2Stream(
	w io.Writer,
	r io.Reader,
	recipientPubCompressed []byte,
	kind string,
	plainSHA256 [32]byte,
	chunkBytes int,
) error {
	ephemPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return fmt.Errorf("tvp2: generate ephemeral key: %w", err)
	}
	var baseNonce [12]byte
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return fmt.Errorf("tvp2: generate base nonce: %w", err)
	}
	return SealTVP2StreamWithEphemeral(w, r, ephemPriv, baseNonce, recipientPubCompressed, kind, plainSHA256, chunkBytes)
}

// OpenTVP2Stream decrypts either a TVP2 alg=0x01 single-shot or alg=0x02 chunked stream from r
// into w, authenticating every AEAD tag and verifying SHA-256(plaintext) == expectedPlainSHA256.
// Returns the envelope algorithm byte (0x01 or 0x02).
func OpenTVP2Stream(
	w io.Writer,
	r io.Reader,
	recipientPriv *secp256k1.PrivateKey,
	kind string,
	expectedPlainSHA256 [32]byte,
) (byte, error) {
	if w == nil || r == nil {
		return 0, errors.New("tvp2: nil reader or writer")
	}
	if recipientPriv == nil || recipientPriv.Key.IsZero() {
		return 0, errors.New("tvp2: nil or zero recipient private key")
	}
	var hdr [TVP2HeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, fmt.Errorf("%w: read envelope header: %w", ErrTVP2TransportRead, err)
	}
	if string(hdr[0:4]) != TVP2EnvelopeMagic {
		return 0, fmt.Errorf("%w: invalid envelope magic", ErrTVP2AuthenticationFailed)
	}
	alg := hdr[4]
	ephemPub := hdr[5:38]
	var baseNonce [12]byte
	copy(baseNonce[:], hdr[38:50])

	sharedX32, err := ComputeTVP2ECDHSharedX32(recipientPriv, ephemPub)
	if err != nil {
		return alg, fmt.Errorf("%w: %w", ErrTVP2AuthenticationFailed, err)
	}
	defer clear(sharedX32[:])

	recipientPub := recipientPriv.PubKey().SerializeCompressed()
	key, _, err := DeriveTVP2SharedKey(sharedX32, kind, expectedPlainSHA256, ephemPub, recipientPub)
	if err != nil {
		return alg, fmt.Errorf("%w: %w", ErrTVP2AuthenticationFailed, err)
	}
	defer clear(key[:])

	aead, err := newAES256GCM(key)
	if err != nil {
		return alg, fmt.Errorf("%w: %w", ErrTVP2AuthenticationFailed, err)
	}
	baseAAD := CanonicalTVP2AAD(kind, expectedPlainSHA256, ephemPub, recipientPub)

	switch alg {
	case TVP2AlgECDHSecp256k1AES256GCM:
		ct, err := io.ReadAll(r)
		if err != nil {
			return alg, fmt.Errorf("%w: read alg=1 body: %w", ErrTVP2TransportRead, err)
		}
		if len(ct) < TVP2GCMTagBytes {
			return alg, fmt.Errorf("%w: truncated alg=1 ciphertext (%dB)", ErrTVP2TransportRead, len(ct))
		}
		pt, err := aead.Open(nil, baseNonce[:], ct, baseAAD)
		if err != nil {
			return alg, fmt.Errorf("%w: alg=1 AEAD open failed: %w", ErrTVP2AuthenticationFailed, err)
		}
		if sha256.Sum256(pt) != expectedPlainSHA256 {
			return alg, ErrTVP2PlainSHA256Mismatch
		}
		if _, err := w.Write(pt); err != nil {
			return alg, fmt.Errorf("%w: %w", ErrTVP2OutputWrite, err)
		}
		return alg, nil

	case TVP2AlgECDHSecp256k1ChunkedAES256GCM:
		hasher := sha256.New()
		var frameHdr [TVP2ChunkFrameHeaderBytes]byte
		var ctBuf, ptBuf []byte
		var chunkIdx uint64

		for {
			if _, err := io.ReadFull(r, frameHdr[:]); err != nil {
				return alg, fmt.Errorf("%w: truncated alg=2 stream before final chunk at idx=%d: %w", ErrTVP2TransportRead, chunkIdx, err)
			}
			plainLen := binary.BigEndian.Uint32(frameHdr[0:4])
			finalFlag := frameHdr[4]
			if finalFlag != 0x00 && finalFlag != 0x01 {
				return alg, fmt.Errorf("%w: invalid chunk final flag 0x%02x", ErrTVP2AuthenticationFailed, finalFlag)
			}
			isFinal := finalFlag == 0x01
			if plainLen > TVP2MaxChunkBytes {
				return alg, fmt.Errorf("%w: chunk %d length %d exceeds max %d", ErrTVP2AuthenticationFailed, chunkIdx, plainLen, TVP2MaxChunkBytes)
			}
			if !isFinal && plainLen == 0 {
				return alg, fmt.Errorf("%w: non-final chunk %d cannot be empty", ErrTVP2AuthenticationFailed, chunkIdx)
			}

			need := int(plainLen) + TVP2GCMTagBytes
			if cap(ctBuf) < need {
				ctBuf = make([]byte, need)
			} else {
				ctBuf = ctBuf[:need]
			}
			if _, err := io.ReadFull(r, ctBuf); err != nil {
				return alg, fmt.Errorf("%w: read chunk %d ciphertext: %w", ErrTVP2TransportRead, chunkIdx, err)
			}

			chunkNonce := DeriveTVP2ChunkNonce(baseNonce, chunkIdx, isFinal)
			chunkAAD := DeriveTVP2ChunkAAD(baseAAD, chunkIdx, isFinal)
			ptChunk, err := aead.Open(ptBuf[:0], chunkNonce[:], ctBuf, chunkAAD)
			if err != nil {
				return alg, fmt.Errorf("%w: alg=2 chunk %d AEAD open failed: %w", ErrTVP2AuthenticationFailed, chunkIdx, err)
			}
			ptBuf = ptChunk
			_, _ = hasher.Write(ptChunk)
			if len(ptChunk) > 0 {
				if _, err := w.Write(ptChunk); err != nil {
					return alg, fmt.Errorf("%w: %w", ErrTVP2OutputWrite, err)
				}
			}

			if isFinal {
				var extra [1]byte
				n, err := r.Read(extra[:])
				if n > 0 {
					return alg, fmt.Errorf("%w: unexpected trailing bytes after final chunk", ErrTVP2AuthenticationFailed)
				}
				if err != nil && !errors.Is(err, io.EOF) {
					return alg, fmt.Errorf("%w: read trailing EOF probe: %w", ErrTVP2TransportRead, err)
				}
				var gotSHA [32]byte
				copy(gotSHA[:], hasher.Sum(nil))
				if gotSHA != expectedPlainSHA256 {
					return alg, ErrTVP2PlainSHA256Mismatch
				}
				return alg, nil
			}
			if chunkIdx == math.MaxUint64 {
				return alg, fmt.Errorf("%w: chunk index overflow", ErrTVP2AuthenticationFailed)
			}
			chunkIdx++
		}

	default:
		return alg, fmt.Errorf("%w: unsupported algorithm 0x%02x", ErrTVP2AuthenticationFailed, alg)
	}
}

// OpenTVP2Envelope decrypts a TVP2 envelope (either alg=0x01 single-shot or alg=0x02 chunked)
// from an in-memory byte slice and verifies SHA-256(plaintext) == expectedPlainSHA256.
func OpenTVP2Envelope(
	recipientPriv *secp256k1.PrivateKey,
	kind string,
	expectedPlainSHA256 [32]byte,
	envelope []byte,
) ([]byte, error) {
	var out bytes.Buffer
	if _, err := OpenTVP2Stream(&out, bytes.NewReader(envelope), recipientPriv, kind, expectedPlainSHA256); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ============================================================================
// IVC4 & ASR1 RFC 6962 Merkle Tree & Delivered File Contracts
// ============================================================================

// IVC4ChunkCount computes the VAE temporal decode chunk count for distilled video track IVC4:
//   - requires frames >= 1 and (frames - 1) % 4 == 0
//   - normalizes bLat == 0 to DefaultIVC4BLat (2)
//   - T_lat = 1 + (frames - 1) / 4
//   - firstLat = min(T_lat, 1 + bLat)
//   - rem = T_lat - firstLat
//   - numChunks = 1 + (rem > 0 ? ceil(rem / bLat) : 0)
func IVC4ChunkCount(frames, bLat uint64) (uint64, error) {
	if frames == 0 || (frames-1)%4 != 0 {
		return 0, fmt.Errorf("ivc4: frames=%d must be >= 1 and satisfy (frames-1)%%4 == 0", frames)
	}
	if bLat == 0 {
		bLat = DefaultIVC4BLat
	}
	tLat := 1 + (frames-1)/4
	firstLat := 1 + bLat
	if tLat < firstLat {
		firstLat = tLat
	}
	rem := tLat - firstLat
	if rem == 0 {
		return 1, nil
	}
	extra := (rem + bLat - 1) / bLat
	return 1 + extra, nil
}

// IVC4LeafCount computes the total RFC 6962 leaf count for an IVC4 anchor opening tree:
//
//	n = steps * callsPerStep + 1 (ZLAT) + numChunks (CHUNK_FRAMES) + 1 (FILE)
func IVC4LeafCount(steps, callsPerStep, frames, bLat uint64) (uint64, error) {
	if steps < 2 || callsPerStep == 0 {
		return 0, fmt.Errorf("ivc4: steps=%d must be >= 2 and callsPerStep=%d >= 1", steps, callsPerStep)
	}
	numChunks, err := IVC4ChunkCount(frames, bLat)
	if err != nil {
		return 0, err
	}
	hi, lo := bits.Mul64(steps, callsPerStep)
	if hi != 0 {
		return 0, errors.New("ivc4: steps * callsPerStep overflow")
	}
	sum, err := CheckedAddUint64(lo, numChunks)
	if err != nil {
		return 0, err
	}
	return CheckedAddUint64(sum, 2)
}

// ASR1LeafCount returns the total RFC 6962 leaf count for an ASR1 transcription tree:
//
//	n = chunks + 2  (HEAD at 0, CHUNK[0..chunks-1] at 1..chunks, FILE at chunks+1)
func ASR1LeafCount(chunks uint64) (uint64, error) {
	if chunks == 0 {
		return 0, errors.New("asr1: chunks must be >= 1")
	}
	return CheckedAddUint64(chunks, 2)
}

// ImgvidTreeLeafHash computes the canonical RFC 6962 multimodal leaf hash:
//
//	SHA-256(0x00 || tag4 || leafType(1B) || u32_be(len(requestID)) || requestID || u32_be(index) || payload)
func ImgvidTreeLeafHash(tag4 string, leafType byte, requestID string, index uint32, payload []byte) ([32]byte, error) {
	var zero [32]byte
	if len(tag4) != 4 {
		return zero, fmt.Errorf("imgvid: tree tag %q must be exactly 4 ASCII bytes", tag4)
	}
	if requestID == "" || !utf8.ValidString(requestID) {
		return zero, errors.New("imgvid: request_id must be non-empty valid UTF-8")
	}
	reqBytes := []byte(requestID)
	buf := make([]byte, 0, 1+4+1+4+len(reqBytes)+4+len(payload))
	buf = append(buf, 0x00)
	buf = append(buf, []byte(tag4)...)
	buf = append(buf, leafType)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(reqBytes)))
	buf = append(buf, reqBytes...)
	buf = binary.BigEndian.AppendUint32(buf, index)
	buf = append(buf, payload...)
	return sha256.Sum256(buf), nil
}

// IVC4LeafHash computes an IVC4 leaf hash (0x00 || "IVC4" || leafType || ...).
func IVC4LeafHash(leafType byte, requestID string, index uint32, payload [32]byte) ([32]byte, error) {
	return ImgvidTreeLeafHash(IVC4TreeTag, leafType, requestID, index, payload[:])
}

// IVC4FileLeafHash computes the terminal FILE leaf (leafType=4, index=0) of an IVC4 tree.
func IVC4FileLeafHash(requestID string, fileSHA256 [32]byte) ([32]byte, error) {
	return IVC4LeafHash(IVC4LeafTypeFile, requestID, 0, fileSHA256)
}

// ASR1LeafHash computes an ASR1 leaf hash (0x00 || "ASR1" || leafType || ...).
func ASR1LeafHash(leafType byte, requestID string, index uint32, payload [32]byte) ([32]byte, error) {
	return ImgvidTreeLeafHash(ASR1TreeTag, leafType, requestID, index, payload[:])
}

// ASR1FileLeafHash computes the terminal FILE leaf (leafType=4, index=0) of an ASR1 tree.
func ASR1FileLeafHash(requestID string, fileSHA256 [32]byte) ([32]byte, error) {
	return ASR1LeafHash(ASR1LeafTypeFile, requestID, 0, fileSHA256)
}

func rfc6962NodeHash(left, right [32]byte) [32]byte {
	var buf [1 + 32 + 32]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

func rfc6962LargestPow2LessThan(n uint64) uint64 {
	return uint64(1) << (bits.Len64(n-1) - 1)
}

// RFC6962MerkleRoot computes the RFC 6962 Merkle Tree Hash over pre-hashed 32-byte leaves,
// splitting recursively at the largest power of two strictly smaller than len(leaves).
func RFC6962MerkleRoot(leaves [][32]byte) ([32]byte, error) {
	if len(leaves) == 0 {
		return sha256.Sum256(nil), errors.New("rfc6962: empty leaves")
	}
	return rfc6962RootSlice(leaves), nil
}

func rfc6962RootSlice(leaves [][32]byte) [32]byte {
	n := uint64(len(leaves))
	if n == 1 {
		return leaves[0]
	}
	k := rfc6962LargestPow2LessThan(n)
	left := rfc6962RootSlice(leaves[:k])
	right := rfc6962RootSlice(leaves[k:])
	return rfc6962NodeHash(left, right)
}

// RFC6962AuditPath returns the RFC 6962 / RFC 9162 §2.1.3.2 inclusion audit path
// (ordered from leaf sibling upward to the root split) for leaves[index].
func RFC6962AuditPath(leaves [][32]byte, index uint64) ([][32]byte, error) {
	n := uint64(len(leaves))
	if n == 0 || index >= n {
		return nil, fmt.Errorf("rfc6962: index %d out of bounds for %d leaves", index, n)
	}
	return rfc6962PathSlice(leaves, index), nil
}

func rfc6962PathSlice(leaves [][32]byte, m uint64) [][32]byte {
	n := uint64(len(leaves))
	if n == 1 {
		return nil
	}
	k := rfc6962LargestPow2LessThan(n)
	if m < k {
		sub := rfc6962PathSlice(leaves[:k], m)
		return append(sub, rfc6962RootSlice(leaves[k:]))
	}
	sub := rfc6962PathSlice(leaves[k:], m-k)
	return append(sub, rfc6962RootSlice(leaves[:k]))
}

// VerifyRFC6962AuditPath verifies an RFC 6962 / RFC 9162 §2.1.3.2 audit path for leaf at
// index in a tree of count leaves against expectedRoot.
func VerifyRFC6962AuditPath(leaf, expectedRoot [32]byte, index, count uint64, path [][32]byte) bool {
	if count == 0 || index >= count {
		return false
	}
	fn, sn, r := index, count-1, leaf
	for _, p := range path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = rfc6962NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = rfc6962NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == expectedRoot
}
