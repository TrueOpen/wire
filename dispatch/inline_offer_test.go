package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

func pbBytesField(fieldNum uint32, payload []byte) []byte {
	var out []byte
	out = binary.AppendUvarint(out, uint64(fieldNum)<<3|2)
	out = binary.AppendUvarint(out, uint64(len(payload)))
	return append(out, payload...)
}

func pbVarintField(fieldNum uint32, v uint64) []byte {
	var out []byte
	out = binary.AppendUvarint(out, uint64(fieldNum)<<3|0)
	return binary.AppendUvarint(out, v)
}

func TestDispatchOfferInlineInputBackwardCompatAndBounds(t *testing.T) {
	var ticketRaw []byte
	for _, row := range published(t) {
		if row.MessageName == "task.v1.DispatchTicketV1" {
			ticketRaw = hexBytes(t, row.Protobuf)
			break
		}
	}
	if len(ticketRaw) == 0 {
		t.Fatal("published DispatchTicketV1 vector not found")
	}
	origPreimage, err := SigningPreimage("task.v1.DispatchTicketV1", ticketRaw)
	if err != nil {
		t.Fatal(err)
	}
	origDigest, err := SigningDigest("task.v1.DispatchTicketV1", ticketRaw)
	if err != nil {
		t.Fatal(err)
	}

	// Legacy offer without inline_input (fields 1..2 only) remains valid.
	legacyOffer := pbBytesField(1, ticketRaw)
	if err := ValidateMessage("nexus.v1.DispatchOfferV1", legacyOffer); err != nil {
		t.Fatalf("legacy DispatchOfferV1 without inline_input rejected: %v", err)
	}

	// Inline offer with DefaultInlineInputMaxBytes (8 MiB) payload and MIME metadata passes strict decode,
	// both standalone and wrapped in a DispatchStreamFrameV1 (variant 6 = offer).
	inlinePayload := bytes.Repeat([]byte("A"), DefaultInlineInputMaxBytes)
	inlineOffer := append([]byte(nil), legacyOffer...)
	inlineOffer = append(inlineOffer, pbBytesField(3, inlinePayload)...)
	inlineOffer = append(inlineOffer, pbBytesField(4, []byte("application/json"))...)
	if err := ValidateMessage("nexus.v1.DispatchOfferV1", inlineOffer); err != nil {
		t.Fatalf("8 MiB inline DispatchOfferV1 rejected: %v", err)
	}

	nonce := bytes.Repeat([]byte{0x42}, StreamNonceSize)
	offerFrame := append(pbBytesField(1, nonce), pbVarintField(2, 1)...)
	offerFrame = append(offerFrame, pbBytesField(6, inlineOffer)...)
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", offerFrame); err != nil {
		t.Fatalf("8 MiB inline DispatchOfferV1 stream frame rejected: %v", err)
	}

	// Embedded DispatchTicketV1 signing preimage and digest are untouched.
	dec, err := decode("nexus.v1.DispatchOfferV1", inlineOffer, 0)
	if err != nil {
		t.Fatal(err)
	}
	gotPreimage, err := SigningPreimage("task.v1.DispatchTicketV1", dec[1][0].bytes)
	if err != nil {
		t.Fatal(err)
	}
	gotDigest, err := SigningDigest("task.v1.DispatchTicketV1", dec[1][0].bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPreimage, origPreimage) || gotDigest != origDigest {
		t.Fatal("ticket signing preimage or digest changed when embedded in inline DispatchOfferV1")
	}

	// Duplicate inline_input field is rejected by strict decode.
	dupInline := append(append([]byte(nil), inlineOffer...), pbBytesField(3, []byte("dup"))...)
	if err := ValidateMessage("nexus.v1.DispatchOfferV1", dupInline); !errors.Is(err, ErrDecode) {
		t.Fatalf("duplicate inline_input accepted: %v", err)
	}

	// Oversized inline_input (> MaxInlineInputBytes) is rejected.
	tooBig := append(append([]byte(nil), legacyOffer...), pbBytesField(3, make([]byte, MaxInlineInputBytes+1))...)
	if err := ValidateMessage("nexus.v1.DispatchOfferV1", tooBig); !errors.Is(err, ErrDecode) {
		t.Fatalf("oversized inline_input accepted: %v", err)
	}

	// Non-offer DispatchStreamFrameV1 (e.g. revoke = field 11) remains capped at MaxMessageBytes.
	revokeInner := append(pbBytesField(1, make([]byte, 32)), pbBytesField(2, make([]byte, 32))...)
	revokeInner = append(revokeInner, pbBytesField(4, make([]byte, MaxMessageBytes-100))...)
	oversizedNonOfferFrame := append(pbBytesField(1, nonce), pbVarintField(2, 1)...)
	oversizedNonOfferFrame = append(oversizedNonOfferFrame, pbBytesField(11, revokeInner)...)
	if len(oversizedNonOfferFrame) <= MaxMessageBytes {
		t.Fatalf("test setup: frame len %d <= MaxMessageBytes", len(oversizedNonOfferFrame))
	}
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", oversizedNonOfferFrame); !errors.Is(err, ErrDecode) {
		t.Fatalf("oversized non-offer DispatchStreamFrameV1 accepted: %v", err)
	}
}

func TestVerifyInlineOfferInput(t *testing.T) {
	payload := []byte(`{"messages":[{"role":"user","content":"hello 1-RTT dispatch"}]}`)
	sum := sha256.Sum256(payload)

	if err := VerifyInlineOfferInput(payload, uint64(len(payload)), sum[:]); err != nil {
		t.Fatalf("valid inline input rejected: %v", err)
	}
	if err := VerifyInlineOfferInput(nil, 0, sum[:]); !errors.Is(err, ErrInlineInputMismatch) {
		t.Fatalf("empty inline input accepted: %v", err)
	}
	if err := VerifyInlineOfferInput(payload, uint64(len(payload)+1), sum[:]); !errors.Is(err, ErrInlineInputMismatch) {
		t.Fatalf("size mismatch accepted: %v", err)
	}
	tampered := bytes.Clone(payload)
	tampered[len(tampered)-2] ^= 0xff
	if err := VerifyInlineOfferInput(tampered, uint64(len(tampered)), sum[:]); !errors.Is(err, ErrInlineInputMismatch) {
		t.Fatalf("tampered payload accepted: %v", err)
	}
	if err := VerifyInlineOfferInput(payload, uint64(len(payload)), sum[:16]); !errors.Is(err, ErrInlineInputMismatch) {
		t.Fatalf("short hash accepted: %v", err)
	}
}
