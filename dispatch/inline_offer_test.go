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

func publishedTicket(t *testing.T) []byte {
	t.Helper()
	for _, row := range published(t) {
		if row.MessageName == "task.v1.DispatchTicketV1" {
			return hexBytes(t, row.Protobuf)
		}
	}
	t.Fatal("published DispatchTicketV1 vector not found")
	return nil
}

func offerFrame(offer []byte) []byte {
	nonce := bytes.Repeat([]byte{0x42}, StreamNonceSize)
	frame := append(pbBytesField(1, nonce), pbVarintField(2, 1)...)
	return append(frame, pbBytesField(6, offer)...)
}

func TestDispatchOfferInlineInputBounds(t *testing.T) {
	ticketRaw := publishedTicket(t)
	origPreimage, err := SigningPreimage("task.v1.DispatchTicketV1", ticketRaw)
	if err != nil {
		t.Fatal(err)
	}
	origDigest, err := SigningDigest("task.v1.DispatchTicketV1", ticketRaw)
	if err != nil {
		t.Fatal(err)
	}

	// An offer without inline_input (fields 1..2 only) is what every release decodes.
	legacyOffer := pbBytesField(1, ticketRaw)
	if err := ValidateMessage("nexus.v1.DispatchOfferV1", legacyOffer); err != nil {
		t.Fatalf("offer without inline_input rejected: %v", err)
	}

	// The recommended bound and the protocol ceiling both pass strict decode, alone and in a
	// stream frame (variant 6), inside the unchanged MaxMessageBytes frame bound.
	for _, size := range []int{1, RecommendedInlineInputMaxBytes, MaxInlineInputBytes} {
		inlineOffer := append(append([]byte(nil), legacyOffer...), pbBytesField(3, bytes.Repeat([]byte("A"), size))...)
		if err := ValidateMessage("nexus.v1.DispatchOfferV1", inlineOffer); err != nil {
			t.Fatalf("%d-byte inline offer rejected: %v", size, err)
		}
		frame := offerFrame(inlineOffer)
		if len(frame) > MaxMessageBytes {
			t.Fatalf("%d-byte inline offer frame is %d bytes, above MaxMessageBytes", size, len(frame))
		}
		if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", frame); err != nil {
			t.Fatalf("%d-byte inline offer frame rejected: %v", size, err)
		}
		// The embedded ticket's signing preimage and digest are untouched.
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
			t.Fatal("ticket signing preimage or digest changed inside an inline offer")
		}
	}

	inline := pbBytesField(3, []byte("prompt"))
	for name, offer := range map[string][]byte{
		"above the ceiling":     append(append([]byte(nil), legacyOffer...), pbBytesField(3, make([]byte, MaxInlineInputBytes+1))...),
		"repeated inline_input": append(append(append([]byte(nil), legacyOffer...), inline...), inline...),
		"reserved field 4":      append(append(append([]byte(nil), legacyOffer...), inline...), pbBytesField(4, []byte("application/json"))...),
	} {
		if err := ValidateMessage("nexus.v1.DispatchOfferV1", offer); !errors.Is(err, ErrDecode) {
			t.Fatalf("%s accepted: %v", name, err)
		}
		if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", offerFrame(offer)); !errors.Is(err, ErrDecode) {
			t.Fatalf("%s accepted in a frame: %v", name, err)
		}
	}

	// No frame, offer or not, exceeds MaxMessageBytes: the inline field did not widen the bound.
	padded := append(append([]byte(nil), legacyOffer...), pbBytesField(3, make([]byte, MaxInlineInputBytes))...)
	padded = append(padded, pbBytesField(2, make([]byte, MaxMessageBytes-MaxInlineInputBytes))...)
	if frame := offerFrame(padded); len(frame) <= MaxMessageBytes {
		t.Fatalf("test setup: frame is %d bytes", len(frame))
	} else if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", frame); !errors.Is(err, ErrDecode) {
		t.Fatalf("offer frame above MaxMessageBytes accepted: %v", err)
	}
}

// TestPreInlineDecoderRefusesInlineOffer pins why inline_input is negotiated: the strict decoder of
// every release before this field (DispatchOfferV1 = {1: ticket, 2: signed_order}) refuses an
// offer that carries it, alone and inside a stream frame, while an offer without it is the same
// bytes as before and still decodes. A Builder therefore sends inline_input only to a Cortex that
// declared InlineInputCapabilityHeader.
func TestPreInlineDecoderRefusesInlineOffer(t *testing.T) {
	current := protoTables["nexus.v1.DispatchOfferV1"]
	protoTables["nexus.v1.DispatchOfferV1"] = messageSpec{
		1: {name: "ticket", kind: kindMessage, message: "task.v1.DispatchTicketV1"},
		2: {name: "signed_order", kind: kindMessage, message: "task.v1.SignedOrderV2"},
	}
	defer func() { protoTables["nexus.v1.DispatchOfferV1"] = current }()

	legacyOffer := pbBytesField(1, publishedTicket(t))
	if err := ValidateMessage("nexus.v1.DispatchOfferV1", legacyOffer); err != nil {
		t.Fatalf("pre-inline decoder refuses an offer without inline_input: %v", err)
	}
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", offerFrame(legacyOffer)); err != nil {
		t.Fatalf("pre-inline decoder refuses an offer frame without inline_input: %v", err)
	}
	inlineOffer := append(append([]byte(nil), legacyOffer...), pbBytesField(3, []byte("prompt"))...)
	if err := ValidateMessage("nexus.v1.DispatchOfferV1", inlineOffer); !errors.Is(err, ErrDecode) {
		t.Fatalf("pre-inline decoder took an inline offer: %v", err)
	}
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", offerFrame(inlineOffer)); !errors.Is(err, ErrDecode) {
		t.Fatalf("pre-inline decoder took an inline offer frame: %v", err)
	}
}

func TestInlineInputCapabilityHeader(t *testing.T) {
	for header, want := range map[string]uint64{
		"":                     0,
		"0":                    0,
		"1":                    1,
		"262144":               RecommendedInlineInputMaxBytes,
		"524288":               MaxInlineInputBytes,
		"524289":               0, // above the ceiling declares nothing rather than being clamped
		"8388608":              0,
		"-1":                   0,
		"256k":                 0,
		" 262144":              0,
		"99999999999999999999": 0,
	} {
		if got := ParseInlineInputCapability(header); got != want {
			t.Errorf("ParseInlineInputCapability(%q) = %d, want %d", header, got, want)
		}
	}
	if got := FormatInlineInputCapability(RecommendedInlineInputMaxBytes); got != "262144" {
		t.Fatalf("FormatInlineInputCapability = %q", got)
	}
	if FormatInlineInputCapability(0) != "" || FormatInlineInputCapability(MaxInlineInputBytes+1) != "" {
		t.Fatal("zero or an over-ceiling bound must declare nothing")
	}
	// Text inputs only: TEXT_GENERATION (1) and CHAT (2).
	for taskType, want := range map[uint32]bool{0: false, 1: true, 2: true, 3: false, 4: false, 5: false, 6: false, 7: false, 8: false, 9: false, 10: false} {
		if InlineInputTaskType(taskType) != want {
			t.Errorf("InlineInputTaskType(%d) = %v, want %v", taskType, !want, want)
		}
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
