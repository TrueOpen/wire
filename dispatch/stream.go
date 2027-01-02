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

// Inline dispatch offer input (DispatchOfferV1.inline_input).
//
// The inline payload rides inside the offer frame, which keeps the one frame
// bound every dispatch stream message has (MaxMessageBytes). Nothing about the
// strict decoder's limits changes for it: a receiver that never opted in still
// reads frames of at most MaxMessageBytes.
const (
	// RecommendedInlineInputMaxBytes (256 KiB) is the recommended deployment
	// value of a Builder's and a Cortex's local inline bound: it covers text
	// prompts and still crosses a 100 Mbps link in about 20 ms, well inside an
	// accept window. It is a recommendation, not a default: inline dispatch is
	// off until both sides opt in.
	RecommendedInlineInputMaxBytes = 256 << 10
	// MaxInlineInputBytes (512 KiB) is the protocol ceiling of inline_input.
	// It leaves half of MaxMessageBytes to the ticket, the signed order and
	// the frame, so an inline offer always fits the unchanged frame bound.
	MaxInlineInputBytes = 512 << 10
	// InlineInputCapabilityHeader is the HTTP request header a Cortex sets on
	// its DispatchStream call to declare that it strict-decodes
	// DispatchOfferV1.inline_input and how many bytes of it it takes: a
	// decimal byte count, 1..MaxInlineInputBytes. A Builder sends
	// inline_input only on a stream whose request carried it, and never more
	// than the declared count. The header is transport metadata: it is not
	// part of any signed message and an endpoint that does not know it
	// ignores it.
	InlineInputCapabilityHeader = "Trueopen-Dispatch-Inline-Input-Max-Bytes"
	// DispatchRecordCapabilityHeader is the HTTP header that opts a stream in
	// to DispatchStreamFrameV1.dispatch_record. A Cortex that can decode the
	// message sets it to DispatchRecordCapabilityValue on its DispatchStream
	// request. A Builder that will send it sets the same header on the
	// response, and only when the request carried it. Without both, nothing
	// changes. Like the header above it is transport metadata.
	DispatchRecordCapabilityHeader = "Trueopen-Dispatch-Record-Notice"
	// DispatchRecordCapabilityValue is the only value that declares it.
	DispatchRecordCapabilityValue = "1"
	// InputAttestationCapabilityHeader is the HTTP header that opts a stream in
	// to DispatchTicketV1.issue_height and answer_by_ms,
	// DispatchAcceptV1.input_held, DispatchStreamFrameV1.input_pending and the
	// reject reason INPUT_NOT_RECEIVED. A Cortex that can decode the ticket fields
	// sets it to InputAttestationCapabilityValue on its DispatchStream request. A
	// Builder that takes the answers sets the same header on the response, and
	// only when the request carried it. Without both, nothing changes.
	InputAttestationCapabilityHeader = "Trueopen-Input-Attestation"
	// InputAttestationCapabilityValue is the only value that declares it.
	InputAttestationCapabilityValue = "1"
	// RecommendedInlineMediaInputMaxBytes (64 KiB) is the recommended deployment
	// value of a Builder's and a Cortex's local bound on the inline input of an
	// image, video or speech order. Like RecommendedInlineInputMaxBytes it is a
	// recommendation, not a default. The protocol ceiling is MaxInlineInputBytes.
	RecommendedInlineMediaInputMaxBytes = 64 << 10
	// InlineMediaInputCapabilityHeader is the HTTP request header a Cortex sets
	// on its DispatchStream call to declare that it takes
	// DispatchOfferV1.inline_input of an IMAGE_GENERATION, VIDEO_GENERATION or
	// SPEECH_GENERATION order, and how many bytes of it: a decimal byte count,
	// 1..MaxInlineInputBytes, written and read like InlineInputCapabilityHeader.
	// The two headers are independent: InlineInputCapabilityHeader declares text
	// orders only. A Builder sends the input of a media order only on a stream
	// whose request carried this header, and never more than the declared count.
	InlineMediaInputCapabilityHeader = "Trueopen-Dispatch-Inline-Media-Input-Max-Bytes"
	// SessionNoticeCapabilityHeader is the HTTP request header a Cortex sets to
	// SessionNoticeCapabilityValue on its DispatchStream call to declare that it
	// decodes DispatchStreamFrameV1.session_notice. A Builder sends the frame
	// only on a stream whose request carried it. Any other value declares
	// nothing.
	SessionNoticeCapabilityHeader = "Trueopen-Session-Notice"
	// SessionNoticeCapabilityValue is the only value that declares it.
	SessionNoticeCapabilityValue = "1"
	// MaxSessionNoticeEntries is the most session ids one
	// DispatchSessionNoticeV1 carries.
	MaxSessionNoticeEntries = 32
	// OutputStopCapabilityHeader is the HTTP header that declares the stop of a
	// text order on the user's final voucher. A Cortex sets it to
	// OutputStopCapabilityValue on its DispatchStream request to declare that it
	// decodes DispatchStreamFrameV1.output_stop; a Builder sends the frame only
	// on a stream whose request carried it. A Builder sets the same header on
	// the responses of its Ingress calls to declare that it serves
	// IngressAPI.SubmitOutputStop. Any other value declares nothing.
	OutputStopCapabilityHeader = "Trueopen-Output-Stop"
	// OutputStopCapabilityValue is the only value that declares it.
	OutputStopCapabilityValue = "1"
	// MaxOutputStopBytes is the most bytes an encoded OutputVoucherV1 sent as
	// an output stop has.
	MaxOutputStopBytes = 1024
)

// Task types whose order input may travel inline (shared.v1.TaskType
// numbers): text under InlineInputCapabilityHeader, media under
// InlineMediaInputCapabilityHeader. The input of any other order type never
// does.
const (
	taskTypeTextGeneration   = 1
	taskTypeChat             = 2
	taskTypeImageGeneration  = 5
	taskTypeVideoGeneration  = 7
	taskTypeSpeechGeneration = 8
)

// InlineInputTaskType reports whether an order of taskType
// (shared.v1.TaskType) may carry its input inline in DispatchOfferV1.
func InlineInputTaskType(taskType uint32) bool {
	return taskType == taskTypeTextGeneration || taskType == taskTypeChat
}

// InlineMediaInputTaskType reports whether an order of taskType
// (shared.v1.TaskType) may carry its input inline in DispatchOfferV1 on a
// stream that declared InlineMediaInputCapabilityHeader: IMAGE_GENERATION,
// VIDEO_GENERATION and SPEECH_GENERATION.
func InlineMediaInputTaskType(taskType uint32) bool {
	return taskType == taskTypeImageGeneration || taskType == taskTypeVideoGeneration || taskType == taskTypeSpeechGeneration
}

// InlineOfferInputBound is the most inline_input bytes a stream takes for an
// order of taskType: textDeclared, the stream's InlineInputCapabilityHeader
// count, for a text order; mediaDeclared, its InlineMediaInputCapabilityHeader
// count, for a media order; 0 for any other. Both counts are what
// ParseInlineInputCapability and ParseInlineMediaInputCapability returned.
func InlineOfferInputBound(taskType uint32, textDeclared, mediaDeclared uint64) uint64 {
	switch {
	case InlineInputTaskType(taskType):
		return textDeclared
	case InlineMediaInputTaskType(taskType):
		return mediaDeclared
	default:
		return 0
	}
}

// ParseInlineMediaInputCapability reads an InlineMediaInputCapabilityHeader
// value by the rules of ParseInlineInputCapability: the declared byte count,
// or 0 when the header is absent, malformed, zero or above MaxInlineInputBytes.
func ParseInlineMediaInputCapability(header string) uint64 {
	return ParseInlineInputCapability(header)
}

// FormatInlineMediaInputCapability is the InlineMediaInputCapabilityHeader
// value that declares maxBytes, or "" when maxBytes declares nothing.
func FormatInlineMediaInputCapability(maxBytes uint64) string {
	return FormatInlineInputCapability(maxBytes)
}

// ErrSessionNotice marks session ids that do not make a DispatchSessionNoticeV1.
var ErrSessionNotice = errors.New("dispatch: invalid session notice")

// ValidateSessionNoticeIDs checks the session ids of a DispatchSessionNoticeV1:
// at most MaxSessionNoticeEntries, each 32 bytes, in strictly ascending byte
// order, so none twice. An empty list is valid. Strict decode does not apply
// the rule: a notice is a hint, and a list that breaks it is no reason to end
// the stream. A Builder calls this before it sends a notice. A Cortex calls it
// on a notice it decoded, and drops a whole notice that fails, keeping the list
// it had.
func ValidateSessionNoticeIDs(ids [][]byte) error {
	if len(ids) > MaxSessionNoticeEntries {
		return fmt.Errorf("%w: %d session ids, at most %d", ErrSessionNotice, len(ids), MaxSessionNoticeEntries)
	}
	for i, id := range ids {
		if len(id) != sha256.Size {
			return fmt.Errorf("%w: session id %d is %d bytes", ErrSessionNotice, i, len(id))
		}
		if i > 0 && bytes.Compare(ids[i-1], id) >= 0 {
			return fmt.Errorf("%w: session ids are not in strictly ascending order at %d", ErrSessionNotice, i)
		}
	}
	return nil
}

// ParseInlineInputCapability reads an InlineInputCapabilityHeader value: the
// declared byte count, or 0 (no inline input) when the header is absent,
// malformed, zero or above MaxInlineInputBytes. A declaration is all or
// nothing so a typo never becomes a silently different bound.
func ParseInlineInputCapability(header string) uint64 {
	if header == "" || len(header) > 7 {
		return 0
	}
	var n uint64
	for _, c := range []byte(header) {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + uint64(c-'0')
	}
	if n > MaxInlineInputBytes {
		return 0
	}
	return n
}

// FormatInlineInputCapability is the InlineInputCapabilityHeader value that
// declares maxBytes, or "" when maxBytes declares nothing (0 or above
// MaxInlineInputBytes).
func FormatInlineInputCapability(maxBytes uint64) string {
	if maxBytes == 0 || maxBytes > MaxInlineInputBytes {
		return ""
	}
	return fmt.Sprintf("%d", maxBytes)
}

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

func validateStreamShape(name string, fields decoded) error {
	switch name {
	case "nexus.v1.DispatchOfferV1":
		if len(fields[3]) != 0 && len(fields[3][0].bytes) > MaxInlineInputBytes {
			return fmt.Errorf("%w: inline_input exceeds %d bytes", ErrDecode, MaxInlineInputBytes)
		}
	case "nexus.v1.DispatchInputPendingV1":
		if len(bytesAt(fields, 1)) != sha256.Size || len(bytesAt(fields, 2)) != sha256.Size {
			return fmt.Errorf("%w: input pending requires raw32 task and ticket hashes", ErrDecode)
		}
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
