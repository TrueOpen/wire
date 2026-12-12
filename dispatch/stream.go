package dispatch

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

// StreamNonceSize is the authenticated per-connection nonce width.
const StreamNonceSize = 32

// StreamSchemaVersion is the only DispatchStreamBindingV1 version.
const StreamSchemaVersion = 1

// Inline dispatch offer bounds (V1.6 §3 step 3 & §4.5).
const (
	// DefaultInlineInputMaxBytes is the initial threshold (8 MiB) up to which
	// a Builder pushes the order input inline inside DispatchOfferV1.
	DefaultInlineInputMaxBytes = 8 << 20
	// MaxInlineInputBytes is the hard protocol ceiling (64 MiB) on inline_input
	// inside DispatchOfferV1, matching the task-data and offer-stage input ceiling.
	MaxInlineInputBytes = 64 << 20
	// MaxOfferMessageBytes bounds a DispatchOfferV1 carrying up to
	// MaxInlineInputBytes of inline_input alongside ticket and signed_order.
	MaxOfferMessageBytes = MaxInlineInputBytes + MaxMessageBytes
	// MaxStreamFrameBytes bounds a DispatchStreamFrameV1 carrying an inline
	// DispatchOfferV1; non-offer frames remain bounded at MaxMessageBytes.
	MaxStreamFrameBytes = MaxOfferMessageBytes + 128
)

// ErrInlineInputMismatch marks an inline_input payload whose byte length or
// SHA-256 digest does not match the signed order and dispatch ticket.
var ErrInlineInputMismatch = errors.New("dispatch: inline input does not match input_hash or input_size_bytes")

// VerifyInlineOfferInput verifies non-empty inline_input bytes from a
// DispatchOfferV1 against expectedSize (order.input_size_bytes) and
// expectedHash (ticket.input_hash / order.input_hash).
func VerifyInlineOfferInput(inlineInput []byte, expectedSize uint64, expectedHash []byte) error {
	if len(inlineInput) == 0 {
		return fmt.Errorf("%w: empty inline input", ErrInlineInputMismatch)
	}
	if len(expectedHash) != 32 {
		return fmt.Errorf("%w: input_hash must be 32 bytes, got %d", ErrInlineInputMismatch, len(expectedHash))
	}
	if uint64(len(inlineInput)) != expectedSize {
		return fmt.Errorf("%w: inline input size %d != order input_size_bytes %d", ErrInlineInputMismatch, len(inlineInput), expectedSize)
	}
	sum := sha256.Sum256(inlineInput)
	if !bytes.Equal(sum[:], expectedHash) {
		return fmt.Errorf("%w: inline input sha256 %x != input_hash %x", ErrInlineInputMismatch, sum[:], expectedHash)
	}
	return nil
}

func validateStreamShape(name string, rawLen int, fields decoded) error {
	switch name {
	case "nexus.v1.DispatchInputResponseV1":
		index, count, total := scalarAt(fields, 6), scalarAt(fields, 7), scalarAt(fields, 4)
		chunk := uint64(len(bytesAt(fields, 5)))
		if count == 0 || index >= count || chunk > total || count == 1 && chunk != total || count > 1 && (chunk == 0 || count > total) {
			return fmt.Errorf("%w: input chunk index/count or whole-input size", ErrDecode)
		}
	case "nexus.v1.DispatchStreamBindingV1":
		if len(fields[1]) != 1 || fields[1][0].varint != StreamSchemaVersion || len(fields[6]) != 1 || len(fields[6][0].bytes) != StreamNonceSize {
			return fmt.Errorf("%w: stream binding requires schema 1 and a raw32 nonce", ErrDecode)
		}
	case "nexus.v1.DispatchStreamFrameV1":
		if len(fields[1]) != 1 || len(fields[1][0].bytes) != StreamNonceSize {
			return fmt.Errorf("%w: stream frame nonce must be raw32", ErrDecode)
		}
		cursor := uint64(0)
		if len(fields[2]) != 0 {
			cursor = fields[2][0].varint
		}
		var message uint32
		for number := range fields {
			if number >= 3 {
				message = number
			}
		}
		if message == 0 {
			return fmt.Errorf("%w: stream frame requires one message", ErrDecode)
		}
		if message != 6 && rawLen > MaxMessageBytes {
			return fmt.Errorf("%w: size or nesting limit", ErrDecode)
		}
		control := message == 3 || message == 17 || message == 18
		if control && cursor != 0 || !control && cursor == 0 {
			return fmt.Errorf("%w: cursor zero is reserved for transport frames", ErrDecode)
		}
		if message == 3 {
			binding, err := decode("nexus.v1.DispatchStreamBindingV1", fields[3][0].bytes, 1)
			if err != nil {
				return err
			}
			if !bytes.Equal(fields[1][0].bytes, binding[6][0].bytes) {
				return fmt.Errorf("%w: frame and binding nonce differ", ErrDecode)
			}
		}
	}
	return nil
}
