package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/cosmos/btcutil/bech32"
)

func testTrueopenAddress(t *testing.T, seed byte) string {
	t.Helper()
	raw := bytes.Repeat([]byte{seed}, 20)
	conv, err := bech32.ConvertBits(raw, 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestInlineMediaDeliveryProofDigestAndHeaderCodec(t *testing.T) {
	h1 := "0x" + strings.Repeat("11", 32)
	h2 := "0x" + strings.Repeat("22", 32)
	h3 := "0x" + strings.Repeat("33", 32)
	h4 := "0x" + strings.Repeat("44", 32)
	h5 := "0x" + strings.Repeat("55", 32)
	h6 := "0x" + strings.Repeat("66", 32)

	proof := InlineMediaDeliveryProofV1{
		ChainID:                   "trueopen-1",
		SessionID:                 "sess-inline-01",
		TaskID:                    h1,
		TaskHash:                  h2,
		DispatchTicketHash:        h3,
		WorkerOperatorAddress:     testTrueopenAddress(t, 0x19),
		ServiceAuthorizationNonce: 7,
		MediaType:                 "image/png",
		OutputHash:                h4,
		OutputSizeBytes:           512 * 1024,
		WorkUnits:                 120,
		AnchorRoot:                h5,
		OpeningSizeBytes:          4096,
		OutputFilePath:            []string{h6},
		MeasuredAudioDurationMS:   0,
		ServiceSignature:          strings.Repeat("ab", 64),
	}

	d1, err := proof.SigningDigest()
	if err != nil {
		t.Fatalf("SigningDigest: %v", err)
	}
	encoded, err := EncodeInlineMediaProofHeader(proof)
	if err != nil {
		t.Fatalf("EncodeInlineMediaProofHeader: %v", err)
	}
	decoded, err := DecodeInlineMediaProofHeader(encoded)
	if err != nil {
		t.Fatalf("DecodeInlineMediaProofHeader: %v", err)
	}
	d2, err := decoded.SigningDigest()
	if err != nil || d1 != d2 {
		t.Fatalf("roundtrip SigningDigest mismatch: %x vs %x (err=%v)", d1, d2, err)
	}

	tampered := proof
	tampered.OutputSizeBytes++
	dTampered, err := tampered.SigningDigest()
	if err != nil || dTampered == d1 {
		t.Fatalf("expected tampered OutputSizeBytes to alter SigningDigest")
	}
}

func TestStreamingSHA256Verifier(t *testing.T) {
	payload := bytes.Repeat([]byte("inline-media-png-chunk-"), 4096) // ~94 KiB
	sum := sha256.Sum256(payload)

	t.Run("ValidMultiChunkStream", func(t *testing.T) {
		v, err := NewStreamingSHA256Verifier(bytes.NewReader(payload), sum, uint64(len(payload)), RecommendedInlineOutputMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		buf := make([]byte, 1024)
		if _, err := io.CopyBuffer(&out, v, buf); err != nil {
			t.Fatalf("expected valid stream to copy cleanly, got %v", err)
		}
		if !v.Verified() || !bytes.Equal(out.Bytes(), payload) {
			t.Fatalf("stream output or verified flag mismatch: hex=%s", hex.EncodeToString(sum[:4]))
		}
	})

	t.Run("CorruptedByteAbortsBeforeCompletion", func(t *testing.T) {
		corrupt := append([]byte(nil), payload...)
		corrupt[len(corrupt)-1] ^= 0xFF
		v, err := NewStreamingSHA256Verifier(bytes.NewReader(corrupt), sum, uint64(len(corrupt)), RecommendedInlineOutputMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(v)
		if !errors.Is(err, ErrInlineOutputHashMismatch) {
			t.Fatalf("expected ErrInlineOutputHashMismatch, got %v", err)
		}
		if v.Verified() {
			t.Fatalf("corrupted stream must never report Verified()==true")
		}
	})

	t.Run("TruncatedAndOverrunStreamsFailClosed", func(t *testing.T) {
		vShort, err := NewStreamingSHA256Verifier(bytes.NewReader(payload[:100]), sum, uint64(len(payload)), RecommendedInlineOutputMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(vShort); !errors.Is(err, ErrInlineOutputSizeMismatch) {
			t.Fatalf("expected ErrInlineOutputSizeMismatch on truncated stream, got %v", err)
		}

		extra := append(append([]byte(nil), payload...), 'X')
		vLong, err := NewStreamingSHA256Verifier(bytes.NewReader(extra), sum, uint64(len(payload)), RecommendedInlineOutputMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(vLong); !errors.Is(err, ErrInlineOutputSizeMismatch) {
			t.Fatalf("expected ErrInlineOutputSizeMismatch on overrun stream, got %v", err)
		}

		if _, err := NewStreamingSHA256Verifier(bytes.NewReader(payload), sum, RecommendedInlineOutputMaxBytes+1, RecommendedInlineOutputMaxBytes); !errors.Is(err, ErrInlineOutputSizeExceeded) {
			t.Fatalf("expected ErrInlineOutputSizeExceeded above maxBytes, got %v", err)
		}
	})
}
