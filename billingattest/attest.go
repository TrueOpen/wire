// Package billingattest defines the canonical TRUEOPEN_BILLING_ATTEST_V2
// content-normalized billing attestation preimage and SHA-256 helpers shared by
// Nexus (C6, D5), Cortex Verifiers and Node.
//
// Per ruling N-11 (C6 §2.1), the digest commits to normalized canonical content
// bytes completely independent of SSE chunk boundaries, JSON wrapper key order
// and server wall-clock timestamps, so Verifiers can deterministically
// recompute it from C4 audit material bundles.
package billingattest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/TrueOpen/wire/dispatch"
)

// DomainBillingAttestV2 is the registered H_FIELDS_V1 domain of a V2 billing
// attestation digest.
const DomainBillingAttestV2 = "TRUEOPEN_BILLING_ATTEST_V2"

// DomainGeneratedTokenIDsV1 is the registered H_FIELDS_V1 domain of the
// generated token-ID vector commitment shared by Node, Cortex and Nexus.
const DomainGeneratedTokenIDsV1 = "TRUEOPEN_GENERATED_TOKEN_IDS_V1"

// MaxCanonicalTokenIDsV1 matches the 32 MiB H_FIELDS_V1 canonical field cap
// (one uint32 count prefix followed by that many uint32 token IDs).
const MaxCanonicalTokenIDsV1 = uint64(((32 << 20) - 4) / 4)

// BillingUnitKind identifies the modality billing unit family in
// TRUEOPEN_BILLING_ATTEST_V2.
type BillingUnitKind uint32

const (
	UnitKindUnspecified BillingUnitKind = 0
	// UnitKindTextOutputTokens bills text/multimodal token generation in output tokens.
	UnitKindTextOutputTokens BillingUnitKind = 1
	// UnitKindAudioDurationUnits bills audio tasks (TTS and ASR); both
	// InferReceiptV3.generated_token_count and attested_billing_units MUST be
	// measured in milliseconds (ms).
	UnitKindAudioDurationUnits BillingUnitKind = 2
	// UnitKindMediaSpecUnits bills image/video tasks in deterministic spec units.
	UnitKindMediaSpecUnits BillingUnitKind = 3
)

// Valid reports whether k is one of the three registered V2 unit kinds.
func (k BillingUnitKind) Valid() bool {
	switch k {
	case UnitKindTextOutputTokens, UnitKindAudioDurationUnits, UnitKindMediaSpecUnits:
		return true
	default:
		return false
	}
}

// ToolCallContent holds one canonical tool call's function name and raw
// UTF-8 argument bytes in stream order.
type ToolCallContent struct {
	Name             []byte
	RawArgumentsUTF8 []byte
}

var (
	ErrEmptyChainID       = errors.New("billingattest: chain_id is empty")
	ErrZeroTaskID         = errors.New("billingattest: task_id is all zero")
	ErrInvalidUnitKind    = errors.New("billingattest: invalid unit_kind")
	ErrInvalidRuleVersion = errors.New("billingattest: billing_rule_version must be > 0")
	ErrTooManyTokenIDs    = errors.New("billingattest: token_ids length exceeds MaxCanonicalTokenIDsV1")
)

var utf8ReplacementChar = []byte{0xef, 0xbf, 0xbd}

// GeneratedTokenIDsHashV1 computes the canonical H_FIELDS_V1 commitment over
// an ordered slice of generated token IDs:
//
//	H_FIELDS_V1("TRUEOPEN_GENERATED_TOKEN_IDS_V1", u32_be(len(ids)) || repeated u32_be(id))
func GeneratedTokenIDsHashV1(tokenIDs []uint32) ([32]byte, uint64, error) {
	if uint64(len(tokenIDs)) > MaxCanonicalTokenIDsV1 {
		return [32]byte{}, 0, fmt.Errorf("%w: %d > %d", ErrTooManyTokenIDs, len(tokenIDs), MaxCanonicalTokenIDsV1)
	}
	rawSize := uint64(4) + uint64(len(tokenIDs))*4
	raw := make([]byte, int(rawSize))
	copy(raw[:4], dispatch.Uint32(uint32(len(tokenIDs))))
	for i, id := range tokenIDs {
		copy(raw[4+i*4:], dispatch.Uint32(id))
	}
	return dispatch.HashFields(DomainGeneratedTokenIDsV1, raw), rawSize, nil
}

// CanonicalToolCallsBytesV2 deterministically frames an ordered sequence of
// (name, raw_arguments_utf8) pairs with u64 big-endian length prefixes. An
// empty tool-call list yields an empty byte slice.
func CanonicalToolCallsBytesV2(calls []ToolCallContent) []byte {
	if len(calls) == 0 {
		return nil
	}
	parts := make([][]byte, 0, 2*len(calls))
	for _, call := range calls {
		parts = append(parts, call.Name, call.RawArgumentsUTF8)
	}
	return dispatch.FieldFrame(parts...)
}

// CanonicalTextContentHashV2 computes canonical_content_sha256 for text
// inference (unit_kind == 1):
//
//	SHA-256(FieldFrame(norm_visible_utf8, norm_reasoning_utf8, canonical_tool_calls_utf8))
//
// Both visibleUTF8 and reasoningUTF8 are normalized through
// NormalizeCanonicalUTF8Tail before framing so that max_output_tokens mid-rune
// truncation (whether an engine emits incomplete UTF-8 prefix bytes or a
// trailing U+FFFD replacement character) hashes identically across Nexus and
// Cortex Verifiers. Tool calls frame only (name, raw_arguments_utf8), excluding
// server-random tool-call IDs, indices and type tags.
func CanonicalTextContentHashV2(visibleUTF8, reasoningUTF8 []byte, toolCalls []ToolCallContent) [32]byte {
	normVisible, _ := NormalizeCanonicalUTF8Tail(visibleUTF8)
	normReasoning, _ := NormalizeCanonicalUTF8Tail(reasoningUTF8)
	frame := dispatch.FieldFrame(normVisible, normReasoning, CanonicalToolCallsBytesV2(toolCalls))
	return sha256.Sum256(frame)
}

// CanonicalMediaContentHashV2 computes canonical_content_sha256 for audio and
// image/video files (unit_kind == 2 or 3): SHA-256 of the raw file bytes.
func CanonicalMediaContentHashV2(rawBytes []byte) [32]byte {
	return sha256.Sum256(rawBytes)
}

// ComputeBillingAttestDigestV2 computes the 32-byte attested_billing_digest:
//
//	H_FIELDS_V1("TRUEOPEN_BILLING_ATTEST_V2",
//	  chain_id, task_id, u32(unit_kind), u64(attested_billing_units),
//	  canonical_content_sha256, u32(billing_rule_version))
//
// billingRuleVersion MUST be strictly greater than 0 (0 is disallowed and
// returns ErrInvalidRuleVersion). For audio tasks (TTS / ASR,
// unit_kind == UnitKindAudioDurationUnits), both receipt generated_token_count
// and attestedBillingUnits are measured in milliseconds (ms).
func ComputeBillingAttestDigestV2(
	chainID string,
	taskID [32]byte,
	unitKind BillingUnitKind,
	attestedBillingUnits uint64,
	canonicalContentSHA256 [32]byte,
	billingRuleVersion uint32,
) ([32]byte, error) {
	if chainID == "" {
		return [32]byte{}, ErrEmptyChainID
	}
	var zero [32]byte
	if taskID == zero {
		return [32]byte{}, ErrZeroTaskID
	}
	if !unitKind.Valid() {
		return [32]byte{}, fmt.Errorf("%w: %d", ErrInvalidUnitKind, uint32(unitKind))
	}
	if billingRuleVersion == 0 {
		return [32]byte{}, ErrInvalidRuleVersion
	}
	return dispatch.HashFields(
		DomainBillingAttestV2,
		[]byte(chainID),
		taskID[:],
		dispatch.Uint32(uint32(unitKind)),
		dispatch.Uint64(attestedBillingUnits),
		canonicalContentSHA256[:],
		dispatch.Uint32(billingRuleVersion),
	), nil
}

// NormalizeCanonicalUTF8Tail normalizes trailing UTF-8 truncation artifacts at
// the end of a canonical text segment:
//  1. If raw ends with U+FFFD (\xef\xbf\xbd) and raw[:len(raw)-3] is valid
//     UTF-8, strips the trailing U+FFFD (3 bytes).
//  2. Otherwise calls StripDanglingTrailingUTF8(raw) to strip 1..3 incomplete
//     trailing UTF-8 prefix bytes.
func NormalizeCanonicalUTF8Tail(raw []byte) (clean []byte, stripped int) {
	if len(raw) >= 3 && bytes.HasSuffix(raw, utf8ReplacementChar) {
		prefix := raw[:len(raw)-3]
		if utf8.Valid(prefix) {
			return prefix, 3
		}
	}
	return StripDanglingTrailingUTF8(raw)
}

// StripDanglingTrailingUTF8 removes 1..3 legal incomplete trailing UTF-8 bytes
// produced when max_output_tokens cuts a multi-byte rune in half (C6 §2.2 ②).
// If raw already ends on a complete rune boundary (or has an invalid interior
// byte rather than a valid incomplete prefix of length 1..3), it returns raw
// unchanged with stripped == 0.
func StripDanglingTrailingUTF8(raw []byte) (clean []byte, stripped int) {
	n := len(raw)
	if n == 0 || utf8.Valid(raw) {
		return raw, 0
	}
	maxCheck := 3
	if n < maxCheck {
		maxCheck = n
	}
	for k := 1; k <= maxCheck; k++ {
		prefix := raw[:n-k]
		tail := raw[n-k:]
		if !utf8.Valid(prefix) {
			continue
		}
		if isIncompleteUTF8Prefix(tail) {
			return prefix, k
		}
	}
	return raw, 0
}

func isIncompleteUTF8Prefix(tail []byte) bool {
	if len(tail) == 0 || len(tail) > 3 {
		return false
	}
	b0 := tail[0]
	var expectedLen int
	switch {
	case b0 >= 0xC2 && b0 <= 0xDF:
		expectedLen = 2
	case b0 >= 0xE0 && b0 <= 0xEF:
		expectedLen = 3
	case b0 >= 0xF0 && b0 <= 0xF4:
		expectedLen = 4
	default:
		return false
	}
	if len(tail) >= expectedLen {
		return false
	}
	for i := 1; i < len(tail); i++ {
		bi := tail[i]
		if bi < 0x80 || bi > 0xBF {
			return false
		}
		if i == 1 {
			switch b0 {
			case 0xE0:
				if bi < 0xA0 {
					return false
				}
			case 0xED:
				if bi > 0x9F {
					return false
				}
			case 0xF0:
				if bi < 0x90 {
					return false
				}
			case 0xF4:
				if bi > 0x8F {
					return false
				}
			}
		}
	}
	return true
}

type sseChunkEnvelope struct {
	Choices []struct {
		Delta struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
			ToolCalls        []struct {
				Index    int `json:"index"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
}

// ExtractCanonicalSSEContentV2 strips all SSE `data:` framing, comments,
// keep-alives, chunk split boundaries, JSON key ordering and wall-clock
// timestamps from an SSE chat-completion stream, returning the deterministic
// canonical (visible_utf8, reasoning_utf8, tool_calls) tuple (C6 §2.1 / N-11).
func ExtractCanonicalSSEContentV2(sseStream []byte) ([]byte, []byte, []byte, []ToolCallContent, error) {
	var visible, reasoning bytes.Buffer
	type toolAcc struct {
		name bytes.Buffer
		args bytes.Buffer
	}
	byIdx := make(map[int]*toolAcc)

	scanner := bufio.NewScanner(bytes.NewReader(sseStream))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" || strings.HasPrefix(line, ":") || strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "id:") || strings.HasPrefix(line, "retry:") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var env sseChunkEnvelope
		if err := json.Unmarshal([]byte(payload), &env); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("billingattest: parse SSE data JSON: %w", err)
		}
		if len(env.Choices) == 0 {
			continue
		}
		d := env.Choices[0].Delta
		if d.Content != "" {
			visible.WriteString(d.Content)
		}
		if d.ReasoningContent != "" {
			reasoning.WriteString(d.ReasoningContent)
		}
		for _, tc := range d.ToolCalls {
			acc := byIdx[tc.Index]
			if acc == nil {
				acc = &toolAcc{}
				byIdx[tc.Index] = acc
			}
			if tc.Function.Name != "" {
				acc.name.WriteString(tc.Function.Name)
			}
			if tc.Function.Arguments != "" {
				acc.args.WriteString(tc.Function.Arguments)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("billingattest: scan SSE stream: %w", err)
	}

	var calls []ToolCallContent
	if len(byIdx) > 0 {
		indices := make([]int, 0, len(byIdx))
		for idx := range byIdx {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		calls = make([]ToolCallContent, 0, len(indices))
		for _, idx := range indices {
			acc := byIdx[idx]
			calls = append(calls, ToolCallContent{
				Name:             append([]byte(nil), acc.name.Bytes()...),
				RawArgumentsUTF8: append([]byte(nil), acc.args.Bytes()...),
			})
		}
	}
	visBytes := visible.Bytes()
	reasBytes := reasoning.Bytes()
	tcBytes := CanonicalToolCallsBytesV2(calls)
	return visBytes, reasBytes, tcBytes, calls, nil
}
