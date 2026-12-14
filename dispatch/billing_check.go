package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Domains and transport headers for C6/D5 off-chain billing verification.
//
// Protocol invariants:
//   - billing_rule_version MUST be > 0 (0 is invalid and rejected by AttestedBillingDigest).
//   - For audio duration tasks (unit_kind == BillingUnitAudioDurationUnits == 2), receipt
//     generated_token_count, attested_billing_units, and measured_audio_duration_ms are all
//     expressed strictly in milliseconds (ms).
const (
	DomainBillingAttestV2     = "TRUEOPEN_BILLING_ATTEST_V2"
	DomainWorkerBillingMetaV1 = "TRUEOPEN_WORKER_BILLING_META_V1"
	DomainInputTokenIDsV1     = "TRUEOPEN_INPUT_TOKEN_IDS_V1"
	DomainGeneratedTokenIDsV1 = "TRUEOPEN_GENERATED_TOKEN_IDS_V1"

	// MaxTokenIDCountV1 matches cortex/internal/nodewire.MaxTokenIDCountV1.
	MaxTokenIDCountV1 = 8_388_607

	// MaxInlineHeaderTokenIDs bounds the number of uint32 token IDs sent inline
	// in an off-chain HTTP/Connect request header (8,192 tokens = 32,772 raw bytes,
	// ~43.7 KiB base64url). Larger sequences use the dedicated off-chain
	// POST /v1/billing/worker-meta/{session_id}/{task_id} endpoint.
	MaxInlineHeaderTokenIDs = 8_192

	// DefaultBillingRuleVersion is the initial rule version for TRUEOPEN_BILLING_ATTEST_V2.
	// Rule versions MUST be strictly positive (> 0); 0 is rejected.
	DefaultBillingRuleVersion uint32 = 1

	// DefaultPromptTemplateOverheadTokens is the conservative chat-template BPE token
	// allowance added to the byte length of the canonical prompt payload when checking
	// engine-reported prompt_tokens (C6 §3.2 C6-03).
	DefaultPromptTemplateOverheadTokens uint64 = 64

	// DefaultMaxTokensPerImage is the conservative per-image visual-token allowance added
	// to the prompt-token upper bound for VLM multimodal requests when a profile spec does
	// not override MaxTokensPerImage (Issue 5).
	DefaultMaxTokensPerImage uint64 = 4_096

	// Off-chain HTTP/Connect headers carrying worker billing metadata from Cortex to Nexus.
	// Nodes with D5 billing verification disabled ignore these headers cleanly.
	BillingPromptTokensHeader    = "Trueopen-Billing-Prompt-Tokens"
	BillingTokenIDsHeader        = "Trueopen-Billing-Token-Ids"
	BillingAudioDurationMSHeader = "Trueopen-Billing-Audio-Duration-Ms"
	BillingWorkerMetaProofHeader = "Trueopen-Billing-Worker-Meta-Proof"
	MaxAudioDurationMSHeader     = "Trueopen-Max-Audio-Duration-Ms"
)

// BillingCheckStatus values per dev/C6/DESIGN.md §2.1.
const (
	BillingCheckStatusUnspecified uint32 = 0
	BillingCheckStatusVerified    uint32 = 1
	BillingCheckStatusPending     uint32 = 2
)

// BillingAnomalyClass values per dev/C6/DESIGN.md §2.1.
const (
	BillingAnomalyUnspecified       uint32 = 0
	BillingAnomalySuspectedMismatch uint32 = 1
	BillingAnomalyRuleUncovered     uint32 = 2
)

// BillingUnitKind values per dev/C6/DESIGN.md §2.1.
//
// Note on units:
//   - BillingUnitTextOutputTokens (1): BPE output token count.
//   - BillingUnitAudioDurationUnits (2): audio duration in milliseconds (ms) — matching
//     audio receipt generated_token_count, attested_billing_units, and measured_audio_duration_ms.
//   - BillingUnitMediaSpecUnits (3): registered image/video spec work_units.
const (
	BillingUnitUnspecified        uint32 = 0
	BillingUnitTextOutputTokens   uint32 = 1
	BillingUnitAudioDurationUnits uint32 = 2
	BillingUnitMediaSpecUnits     uint32 = 3
)

var (
	ErrBillingAttestation = errors.New("dispatch: invalid billing attestation parameters")
	ErrTokenIDsEncoding   = errors.New("dispatch: invalid token IDs artifact")
	ErrWorkerBillingMeta  = errors.New("dispatch: invalid worker billing metadata proof")
)

// WorkerBillingMetadataProofV1 is signed by the assigned Cortex Worker's service key
// to authenticate pre-chain / off-chain (prompt_tokens, generated_token_ids, measured_audio_duration_ms)
// delivered to Nexus right after stream Fin or alongside receipt submission.
// MeasuredAudioDurationMS is in milliseconds (ms).
type WorkerBillingMetadataProofV1 struct {
	ChainID                   string `json:"chain_id"`
	SessionID                 string `json:"session_id"`
	TaskID                    string `json:"task_id"`
	TaskHash                  string `json:"task_hash"`
	DispatchTicketHash        string `json:"dispatch_ticket_hash"`
	WorkerOperatorAddress     string `json:"worker_operator_address"`
	ServiceAuthorizationNonce uint64 `json:"service_authorization_nonce"`
	PromptTokens              uint64 `json:"prompt_tokens"`
	GeneratedTokenCount       uint64 `json:"generated_token_count"`
	GeneratedTokenIDsHash     string `json:"generated_token_ids_hash"`
	MeasuredAudioDurationMS   uint64 `json:"measured_audio_duration_ms,omitempty"`
	ServiceSignature          string `json:"service_signature"`
}

// SigningDigest validates WorkerBillingMetadataProofV1 and returns its canonical
// H_FIELDS_V1 signing digest under DomainWorkerBillingMetaV1.
func (p WorkerBillingMetadataProofV1) SigningDigest() ([32]byte, error) {
	if strings.TrimSpace(p.ChainID) == "" || !utf8.ValidString(p.ChainID) {
		return [32]byte{}, fmt.Errorf("%w: empty or invalid chain_id", ErrWorkerBillingMeta)
	}
	if strings.TrimSpace(p.SessionID) == "" || !utf8.ValidString(p.SessionID) {
		return [32]byte{}, fmt.Errorf("%w: empty or invalid session_id", ErrWorkerBillingMeta)
	}
	workerBytes, err := AddressBytes(strings.TrimSpace(p.WorkerOperatorAddress))
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: worker_operator_address: %v", ErrWorkerBillingMeta, err)
	}
	taskID, err := ParseHexHash32(p.TaskID)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: task_id: %v", ErrWorkerBillingMeta, err)
	}
	taskHash, err := ParseHexHash32(p.TaskHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: task_hash: %v", ErrWorkerBillingMeta, err)
	}
	ticketHash, err := ParseHexHash32(p.DispatchTicketHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: dispatch_ticket_hash: %v", ErrWorkerBillingMeta, err)
	}
	tokenIDsHash, err := ParseHexHash32(p.GeneratedTokenIDsHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: generated_token_ids_hash: %v", ErrWorkerBillingMeta, err)
	}
	if p.GeneratedTokenCount > MaxTokenIDCountV1 {
		return [32]byte{}, fmt.Errorf("%w: generated_token_count %d exceeds %d", ErrWorkerBillingMeta, p.GeneratedTokenCount, MaxTokenIDCountV1)
	}
	return HashFields(
		DomainWorkerBillingMetaV1,
		[]byte(p.ChainID),
		[]byte(p.SessionID),
		taskID[:],
		taskHash[:],
		ticketHash[:],
		workerBytes,
		Uint64(p.ServiceAuthorizationNonce),
		Uint64(p.PromptTokens),
		Uint64(p.GeneratedTokenCount),
		tokenIDsHash[:],
		Uint64(p.MeasuredAudioDurationMS),
	), nil
}

// EncodeWorkerBillingMetaHeader encodes WorkerBillingMetadataProofV1 as base64url JSON.
func EncodeWorkerBillingMetaHeader(proof WorkerBillingMetadataProofV1) (string, error) {
	if _, err := proof.SigningDigest(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return "", fmt.Errorf("%w: marshal: %v", ErrWorkerBillingMeta, err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeWorkerBillingMetaHeader decodes and validates a BillingWorkerMetaProofHeader value.
func DecodeWorkerBillingMetaHeader(encoded string) (WorkerBillingMetadataProofV1, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return WorkerBillingMetadataProofV1{}, fmt.Errorf("%w: empty header", ErrWorkerBillingMeta)
	}
	if len(trimmed) > 16<<10 {
		return WorkerBillingMetadataProofV1{}, fmt.Errorf("%w: header too large", ErrWorkerBillingMeta)
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return WorkerBillingMetadataProofV1{}, fmt.Errorf("%w: base64 decode: %v", ErrWorkerBillingMeta, err)
	}
	var proof WorkerBillingMetadataProofV1
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&proof); err != nil {
		return WorkerBillingMetadataProofV1{}, fmt.Errorf("%w: json decode: %v", ErrWorkerBillingMeta, err)
	}
	if _, err := proof.SigningDigest(); err != nil {
		return WorkerBillingMetadataProofV1{}, err
	}
	return proof, nil
}

// EncodeTokenIDs encodes a uint32 token ID sequence as u32_be(count) followed by
// u32_be(id) for each token, matching cortex/internal/nodewire.EncodeTokenIDs.
func EncodeTokenIDs(ids []uint32) ([]byte, error) {
	if len(ids) > MaxTokenIDCountV1 {
		return nil, fmt.Errorf("%w: token count %d exceeds %d", ErrTokenIDsEncoding, len(ids), MaxTokenIDCountV1)
	}
	raw := make([]byte, 4+4*len(ids))
	binary.BigEndian.PutUint32(raw[:4], uint32(len(ids)))
	for i, id := range ids {
		binary.BigEndian.PutUint32(raw[4+4*i:], id)
	}
	return raw, nil
}

// DecodeTokenIDs decodes a u32_be-framed token ID vector, rejecting truncated,
// trailing, or oversized payloads prior to slice allocation.
func DecodeTokenIDs(raw []byte) ([]uint32, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("%w: artifact shorter than 4-byte count", ErrTokenIDsEncoding)
	}
	count := binary.BigEndian.Uint32(raw[:4])
	if count > MaxTokenIDCountV1 {
		return nil, fmt.Errorf("%w: token count %d exceeds %d", ErrTokenIDsEncoding, count, MaxTokenIDCountV1)
	}
	if uint64(len(raw)) != 4+4*uint64(count) {
		return nil, fmt.Errorf("%w: size %d does not match count %d", ErrTokenIDsEncoding, len(raw), count)
	}
	ids := make([]uint32, int(count))
	for i := range ids {
		ids[i] = binary.BigEndian.Uint32(raw[4+4*i:])
	}
	return ids, nil
}

// InputTokenIDsHash computes H_FIELDS_V1("TRUEOPEN_INPUT_TOKEN_IDS_V1", EncodeTokenIDs(ids)).
func InputTokenIDsHash(ids []uint32) ([32]byte, error) {
	raw, err := EncodeTokenIDs(ids)
	if err != nil {
		return [32]byte{}, err
	}
	return HashFields(DomainInputTokenIDsV1, raw), nil
}

// GeneratedTokenIDsHash computes H_FIELDS_V1("TRUEOPEN_GENERATED_TOKEN_IDS_V1", EncodeTokenIDs(ids)),
// matching WorkerTokenCommitmentV1.generated_token_ids_hash.
func GeneratedTokenIDsHash(ids []uint32) ([32]byte, error) {
	raw, err := EncodeTokenIDs(ids)
	if err != nil {
		return [32]byte{}, err
	}
	return HashFields(DomainGeneratedTokenIDsV1, raw), nil
}

// EncodeTokenIDsHeader encodes up to MaxInlineHeaderTokenIDs as base64url (no padding)
// for transport in BillingTokenIDsHeader.
func EncodeTokenIDsHeader(ids []uint32) (string, error) {
	if len(ids) > MaxInlineHeaderTokenIDs {
		return "", fmt.Errorf("%w: %d tokens exceeds inline header limit %d", ErrTokenIDsEncoding, len(ids), MaxInlineHeaderTokenIDs)
	}
	raw, err := EncodeTokenIDs(ids)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeTokenIDsHeader decodes a BillingTokenIDsHeader value produced by EncodeTokenIDsHeader.
func DecodeTokenIDsHeader(encoded string) ([]uint32, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty token IDs header", ErrTokenIDsEncoding)
	}
	maxEncodedLen := base64.RawURLEncoding.EncodedLen(4 + 4*MaxInlineHeaderTokenIDs)
	if len(trimmed) > maxEncodedLen {
		return nil, fmt.Errorf("%w: encoded header length %d exceeds max %d", ErrTokenIDsEncoding, len(trimmed), maxEncodedLen)
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 decode: %v", ErrTokenIDsEncoding, err)
	}
	ids, err := DecodeTokenIDs(raw)
	if err != nil {
		return nil, err
	}
	if len(ids) > MaxInlineHeaderTokenIDs {
		return nil, fmt.Errorf("%w: %d tokens exceeds inline header limit %d", ErrTokenIDsEncoding, len(ids), MaxInlineHeaderTokenIDs)
	}
	return ids, nil
}

// ParseUint64Header parses a strict decimal uint64 HTTP header value.
func ParseUint64Header(raw string) (uint64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// TokenTransportComparison summarizes the byte size overhead of carrying the full
// uint32[] token ID sequence off-chain (Cortex -> Nexus) versus carrying only
// hash + count (32-byte SHA-256 + 8-byte uint64 = 40 bytes) on-chain.
type TokenTransportComparison struct {
	TokenCount               int
	SequenceRawBytes         int
	SequenceBase64Bytes      int
	HashPlusCountRawBytes    int
	HashPlusCountBase64Bytes int
	FitsInlineHeader         bool
}

// CompareTokenTransportOverhead computes exact raw and base64url byte footprints
// for n generated tokens under both representations.
func CompareTokenTransportOverhead(n int) TokenTransportComparison {
	if n < 0 {
		n = 0
	}
	seqRaw := 4 + 4*n
	hashCountRaw := 32 + 8
	return TokenTransportComparison{
		TokenCount:               n,
		SequenceRawBytes:         seqRaw,
		SequenceBase64Bytes:      base64.RawURLEncoding.EncodedLen(seqRaw),
		HashPlusCountRawBytes:    hashCountRaw,
		HashPlusCountBase64Bytes: base64.RawURLEncoding.EncodedLen(hashCountRaw),
		FitsInlineHeader:         n <= MaxInlineHeaderTokenIDs,
	}
}

// AttestedBillingDigest computes the C6 §2.1 TRUEOPEN_BILLING_ATTEST_V2 digest.
//
// Per dev/C6/DESIGN.md §2.1:
//   - status == VERIFIED (1): anomalyClass MUST be UNSPECIFIED (0); returns zero32.
//   - status == PENDING (2) && anomalyClass == RULE_UNCOVERED (2): returns zero32.
//   - status == PENDING (2) && anomalyClass == SUSPECTED_MISMATCH (1):
//     ruleVersion MUST be > 0 (0 is rejected with ErrBillingAttestation), and for
//     unitKind == BillingUnitAudioDurationUnits (2), attestedUnits MUST be in milliseconds (ms).
//     Computes:
//     H_FIELDS_V1("TRUEOPEN_BILLING_ATTEST_V2",
//     chain_id, task_id_raw32, u32_be(unit_kind), u64_be(attested_billing_units),
//     canonical_content_sha256_raw32, u32_be(billing_rule_version)).
func AttestedBillingDigest(
	status uint32,
	anomalyClass uint32,
	chainID string,
	taskID [32]byte,
	unitKind uint32,
	attestedUnits uint64,
	canonicalContentSHA256 [32]byte,
	ruleVersion uint32,
) ([32]byte, error) {
	switch status {
	case BillingCheckStatusVerified:
		if anomalyClass != BillingAnomalyUnspecified {
			return [32]byte{}, fmt.Errorf("%w: VERIFIED status requires anomaly_class=0, got %d", ErrBillingAttestation, anomalyClass)
		}
		return [32]byte{}, nil

	case BillingCheckStatusPending:
		switch anomalyClass {
		case BillingAnomalyRuleUncovered:
			return [32]byte{}, nil
		case BillingAnomalySuspectedMismatch:
			if strings.TrimSpace(chainID) == "" || !utf8.ValidString(chainID) {
				return [32]byte{}, fmt.Errorf("%w: chain_id must be non-empty valid UTF-8", ErrBillingAttestation)
			}
			if unitKind < BillingUnitTextOutputTokens || unitKind > BillingUnitMediaSpecUnits {
				return [32]byte{}, fmt.Errorf("%w: invalid unit_kind %d", ErrBillingAttestation, unitKind)
			}
			if ruleVersion == 0 {
				return [32]byte{}, fmt.Errorf("%w: billing_rule_version must be > 0", ErrBillingAttestation)
			}
			return HashFields(
				DomainBillingAttestV2,
				[]byte(chainID),
				taskID[:],
				Uint32(unitKind),
				Uint64(attestedUnits),
				canonicalContentSHA256[:],
				Uint32(ruleVersion),
			), nil
		default:
			return [32]byte{}, fmt.Errorf("%w: PENDING status requires anomaly_class in {1,2}, got %d", ErrBillingAttestation, anomalyClass)
		}

	default:
		return [32]byte{}, fmt.Errorf("%w: unsupported billing_status %d", ErrBillingAttestation, status)
	}
}

// CanonicalToolCall represents one normalized tool call accumulated across streaming
// deltas without SSE framing, chunk boundaries, or timestamps (C6 §2.1 N-11).
//
// Note: Index is used strictly to order tool calls in stream emission order before hashing.
// ID, Index, and Type are provider-synthesized fields and NEVER enter CanonicalTextContentSHA256;
// only Name and raw UTF-8 Arguments enter the hash preimage.
type CanonicalToolCall struct {
	Index     uint32
	ID        string
	Type      string
	Name      string
	Arguments []byte
}

// CanonicalTextAccumulator collects pure normalized text output across arbitrary
// streaming chunk boundaries so that CanonicalContentSHA256 depends solely on the
// logical visible text, reasoning text, and tool-call (name, arguments) payloads (C6 §2.1 N-11).
type CanonicalTextAccumulator struct {
	visible   bytes.Buffer
	reasoning bytes.Buffer
	tools     map[uint32]*CanonicalToolCall
}

// NewCanonicalTextAccumulator constructs an empty canonical content accumulator.
func NewCanonicalTextAccumulator() *CanonicalTextAccumulator {
	return &CanonicalTextAccumulator{
		tools: make(map[uint32]*CanonicalToolCall),
	}
}

// AppendVisible appends raw normalized visible content bytes from a stream delta.
func (a *CanonicalTextAccumulator) AppendVisible(chunk []byte) {
	if len(chunk) > 0 {
		_, _ = a.visible.Write(chunk)
	}
}

// AppendReasoning appends raw normalized reasoning/thinking content bytes from a stream delta.
func (a *CanonicalTextAccumulator) AppendReasoning(chunk []byte) {
	if len(chunk) > 0 {
		_, _ = a.reasoning.Write(chunk)
	}
}

// AppendToolCallDelta merges one streaming tool_call delta by its zero-based index.
func (a *CanonicalTextAccumulator) AppendToolCallDelta(index uint32, id, callType, funcName string, argsChunk []byte) {
	if a.tools == nil {
		a.tools = make(map[uint32]*CanonicalToolCall)
	}
	tc, ok := a.tools[index]
	if !ok {
		tc = &CanonicalToolCall{Index: index}
		a.tools[index] = tc
	}
	if id != "" {
		tc.ID += id
	}
	if callType != "" && tc.Type == "" {
		tc.Type = callType
	}
	if funcName != "" {
		tc.Name += funcName
	}
	if len(argsChunk) > 0 {
		tc.Arguments = append(tc.Arguments, argsChunk...)
	}
}

// VisibleBytes returns the accumulated visible content bytes.
func (a *CanonicalTextAccumulator) VisibleBytes() []byte {
	return a.visible.Bytes()
}

// ReasoningBytes returns the accumulated reasoning content bytes.
func (a *CanonicalTextAccumulator) ReasoningBytes() []byte {
	return a.reasoning.Bytes()
}

// ToolCalls returns the accumulated tool calls ordered by index ascending.
func (a *CanonicalTextAccumulator) ToolCalls() []CanonicalToolCall {
	if len(a.tools) == 0 {
		return nil
	}
	indices := make([]int, 0, len(a.tools))
	for idx := range a.tools {
		indices = append(indices, int(idx))
	}
	sort.Ints(indices)
	out := make([]CanonicalToolCall, 0, len(indices))
	for _, idx := range indices {
		tc := a.tools[uint32(idx)]
		cp := CanonicalToolCall{
			Index:     tc.Index,
			ID:        tc.ID,
			Type:      tc.Type,
			Name:      tc.Name,
			Arguments: append([]byte(nil), tc.Arguments...),
		}
		out = append(out, cp)
	}
	return out
}

func orderedCanonicalToolCalls(toolCalls []CanonicalToolCall) []CanonicalToolCall {
	if len(toolCalls) == 0 {
		return nil
	}
	ordered := make([]CanonicalToolCall, len(toolCalls))
	copy(ordered, toolCalls)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Index < ordered[j].Index })
	return ordered
}

// NormalizeCanonicalUTF8Tail normalizes a canonical text segment's trailing truncation boundary
// so detokenizers that emit a trailing U+FFFD (\xef\xbf\xbd), detokenizers that withhold incomplete
// trailing UTF-8 prefix bytes, and raw token byte concatenations Ending on 1..3 incomplete RFC 3629
// UTF-8 prefix bytes all produce identical canonical bytes (Issue 4, Golden Vector 3):
//   - If segment ends with U+FFFD (\xef\xbf\xbd) and segment[:len-3] is valid UTF-8, strip trailing \xef\xbf\xbd;
//   - Else if segment is not valid UTF-8 and ends with 1..3 legal incomplete RFC 3629 UTF-8 prefix bytes
//     whose preceding prefix is valid UTF-8, strip those 1..3 dangling bytes;
//   - Otherwise return segment unchanged.
func NormalizeCanonicalUTF8Tail(segment []byte) []byte {
	if len(segment) == 0 {
		return nil
	}
	if len(segment) >= 3 &&
		segment[len(segment)-3] == 0xef &&
		segment[len(segment)-2] == 0xbf &&
		segment[len(segment)-1] == 0xbd &&
		utf8.Valid(segment[:len(segment)-3]) {
		return segment[:len(segment)-3]
	}
	if !utf8.Valid(segment) {
		if dangling := incompleteTrailingUTF8Bytes(segment); dangling > 0 {
			return segment[:len(segment)-dangling]
		}
	}
	return segment
}

// CanonicalTextContentSHA256 computes the C6 §2.1 N-11 3-segment canonical content digest
// from normalized visible UTF-8, normalized reasoning UTF-8, and ordered tool calls
// (Name and raw Arguments only; ID, Index, and Type are excluded from the preimage):
//
//	toolsFrame = FieldFrame(tc0.Name, tc0.Arguments, tc1.Name, tc1.Arguments, ...)  (empty when len(toolCalls) == 0)
//	digest     = SHA-256(FieldFrame(NormalizeCanonicalUTF8Tail(visibleUTF8), NormalizeCanonicalUTF8Tail(reasoningUTF8), toolsFrame))
func CanonicalTextContentSHA256(visibleUTF8, reasoningUTF8 []byte, toolCalls []CanonicalToolCall) [32]byte {
	normVisible := NormalizeCanonicalUTF8Tail(visibleUTF8)
	normReasoning := NormalizeCanonicalUTF8Tail(reasoningUTF8)
	var toolsFrame []byte
	if len(toolCalls) > 0 {
		ordered := orderedCanonicalToolCalls(toolCalls)
		flat := make([][]byte, 0, len(ordered)*2)
		for _, tc := range ordered {
			flat = append(flat, []byte(tc.Name), tc.Arguments)
		}
		toolsFrame = FieldFrame(flat...)
	}
	return sha256.Sum256(FieldFrame(normVisible, normReasoning, toolsFrame))
}

// Digest returns CanonicalTextContentSHA256 over the accumulated stream content.
func (a *CanonicalTextAccumulator) Digest() [32]byte {
	return CanonicalTextContentSHA256(a.visible.Bytes(), a.reasoning.Bytes(), a.ToolCalls())
}

// BillingTemplateSpecV1 defines the deterministic BPE vocabulary and template boundary
// rules used by Nexus to verify generated_token_ids against canonical content bytes (C6 §2.2).
type BillingTemplateSpecV1 struct {
	// VocabRawBytes maps token_id -> raw byte slice emitted by that token.
	VocabRawBytes [][]byte
	// StopTokenIDs marks EOS / stop token IDs that terminate generation, emit 0 visible
	// bytes, and count as 1 valid generated token when appearing at the final position.
	StopTokenIDs map[uint32]bool
	// SpecialSilentTokens marks non-stop control tokens (such as BOS or empty template markers)
	// that legitimately emit 0 visible bytes.
	SpecialSilentTokens map[uint32]bool
	// SpecialAddedTokens marks tokenizer added tokens flagged special (tokenizer.json
	// added_tokens[].special). A detokenizer may render them literally or skip them
	// (skip_special_tokens), so verification accepts both renderings.
	SpecialAddedTokens map[uint32]bool
	// StopSequences lists string/byte stop sequences configured on the generation request
	// or chat template. Tokens up to and including the token completing the first stop
	// sequence are billable even though the stop sequence suffix is stripped from visible output.
	StopSequences [][]byte
	// MaxOutputTokens is the order's generation_params.max_output_tokens (0 if unbounded).
	// Used by C6 §2.2 Rule 2 to allow 1..3 incomplete trailing UTF-8 bytes on hard length cutoff.
	MaxOutputTokens uint64
	// ReasoningOpenTag and ReasoningCloseTag optionally specify template tags (e.g. "<think>", "</think>")
	// stripped when routing reasoning tokens into reasoning_content.
	ReasoningOpenTag  []byte
	ReasoningCloseTag []byte
	// StartsInReasoningBlock indicates Qwen3.5 / GLM-4.7 style templates that pre-insert "<think>"
	// at the end of the prompt so model output begins directly inside reasoning and closes with
	// "</think>" without requiring a leading "<think>" token (head "<think>" is also absorbed if emitted).
	StartsInReasoningBlock bool
	// ReasoningParser optionally names the frozen REASONING_PARSER_V1 parser (e.g. "qwen3@1", "glm47@1").
	ReasoningParser string
	// ToolCallParser optionally names the frozen TOOL_CALL_PARSER_V1 parser (e.g. "hermes@1", "qwen3_coder@1").
	ToolCallParser string
	// ToolCallOpenTag and ToolCallCloseTag override default "<tool_call>" / "</tool_call>" markers when set.
	ToolCallOpenTag  []byte
	ToolCallCloseTag []byte
	// UncoveredToolCallTemplate indicates that tool-call grammar tokens for this profile
	// are not deterministically invertible to CanonicalToolCall bytes; when tool calls are
	// present in the stream, verification degrades safely to PENDING + RULE_UNCOVERED (C6 §2.1).
	UncoveredToolCallTemplate bool
	// MaxTokensPerImage overrides DefaultMaxTokensPerImage (4096) for VLM multimodal input bounds.
	MaxTokensPerImage uint64
	// PromptOverheadTokens is this profile's chat-template allowance for the prompt-token upper
	// bound (spec field prompt_template_overhead_tokens). When set it replaces
	// DefaultPromptTemplateOverheadTokens; a larger Builder-configured allowance still wins. Qwen3.5
	// and Qwen3.8 templates insert a reasoning-effort system prompt and a tool preamble that exceed
	// the 64-token default.
	PromptOverheadTokens uint64
	// ImageTokenAlgorithm declares how this model turns one image into prompt tokens (D5 round 3
	// new 3): ImageTokensMaxPatchOrCeiling (the default, also when empty), ImageTokensFixed
	// (ImageFixedTokens per image, e.g. LLaVA 576), ImageTokensTiles (ImageMaxTiles x
	// ImageTokensPerTile per image, e.g. InternVL) or ImageTokensPatch (the request's patch_tokens).
	ImageTokenAlgorithm string
	ImageFixedTokens    uint64
	ImageMaxTiles       uint64
	ImageTokensPerTile  uint64
	// RuleVersion enters TRUEOPEN_BILLING_ATTEST_V2 (defaults to DefaultBillingRuleVersion when 0; must be > 0).
	RuleVersion uint32
}

// TextBillingVerifyInput bundles the receipt claim, off-chain token sequence, optional
// WorkerTokenCommitmentV1 digest, and streamed canonical content for VerifyTextTokenBilling.
type TextBillingVerifyInput struct {
	ChainID                 string
	TaskID                  [32]byte
	ClaimedCompletionTokens uint64
	GeneratedTokenIDs       []uint32
	ExpectedTokenIDsHash    *[32]byte
	VisibleUTF8             []byte
	ReasoningUTF8           []byte
	ToolCalls               []CanonicalToolCall
	Spec                    *BillingTemplateSpecV1
}

// TextBillingVerifyResult reports the outcome of C6 §2.1/§2.2 async token verification.
type TextBillingVerifyResult struct {
	Status                   uint32
	AnomalyClass             uint32
	VerifiedCompletionTokens uint64
	HasVerifiedCompletion    bool
	AttestedBillingUnits     uint64
	CanonicalContentSHA256   [32]byte
	AttestedBillingDigest    [32]byte
	RuleVersion              uint32
	Reason                   string
}

// VerifyTextTokenBilling verifies an engine-reported uint32[] output token sequence
// against WorkerTokenCommitmentV1 (when provided), receipt.generated_token_count, and
// the streamed 3-segment canonical normalized content bytes under C6 §2.2 Rules 1-3.
func VerifyTextTokenBilling(in TextBillingVerifyInput) (TextBillingVerifyResult, error) {
	ruleVersion := DefaultBillingRuleVersion
	if in.Spec != nil && in.Spec.RuleVersion != 0 {
		ruleVersion = in.Spec.RuleVersion
	}
	canonicalDigest := CanonicalTextContentSHA256(in.VisibleUTF8, in.ReasoningUTF8, in.ToolCalls)

	mismatch := func(attestedUnits uint64, reason string) (TextBillingVerifyResult, error) {
		digest, err := AttestedBillingDigest(
			BillingCheckStatusPending,
			BillingAnomalySuspectedMismatch,
			in.ChainID,
			in.TaskID,
			BillingUnitTextOutputTokens,
			attestedUnits,
			canonicalDigest,
			ruleVersion,
		)
		if err != nil {
			return TextBillingVerifyResult{}, err
		}
		return TextBillingVerifyResult{
			Status:                 BillingCheckStatusPending,
			AnomalyClass:           BillingAnomalySuspectedMismatch,
			HasVerifiedCompletion:  false,
			AttestedBillingUnits:   attestedUnits,
			CanonicalContentSHA256: canonicalDigest,
			AttestedBillingDigest:  digest,
			RuleVersion:            ruleVersion,
			Reason:                 reason,
		}, nil
	}

	uncovered := func(reason string) TextBillingVerifyResult {
		return TextBillingVerifyResult{
			Status:                 BillingCheckStatusPending,
			AnomalyClass:           BillingAnomalyRuleUncovered,
			HasVerifiedCompletion:  false,
			AttestedBillingUnits:   in.ClaimedCompletionTokens,
			CanonicalContentSHA256: canonicalDigest,
			AttestedBillingDigest:  [32]byte{},
			RuleVersion:            ruleVersion,
			Reason:                 reason,
		}
	}

	// If no vocabulary/template spec is registered for this model profile, degrade safely
	// to PENDING + RULE_UNCOVERED (never falsely accuse or dock an honest miner).
	if in.Spec == nil || len(in.Spec.VocabRawBytes) == 0 {
		return uncovered("missing_billing_template_spec"), nil
	}
	if len(in.GeneratedTokenIDs) == 0 && in.ClaimedCompletionTokens > 0 {
		return uncovered("missing_offchain_token_ids"), nil
	}

	// 1. Check token count matches receipt claim.
	if uint64(len(in.GeneratedTokenIDs)) != in.ClaimedCompletionTokens {
		return mismatch(uint64(len(in.GeneratedTokenIDs)), "token_id_len_mismatch_claimed_count")
	}

	// 2. Check GeneratedTokenIDsHash against WorkerTokenCommitmentV1 when available.
	if in.ExpectedTokenIDsHash != nil {
		gotHash, err := GeneratedTokenIDsHash(in.GeneratedTokenIDs)
		if err != nil {
			return mismatch(0, "invalid_token_id_sequence")
		}
		if gotHash != *in.ExpectedTokenIDsHash {
			return mismatch(0, "worker_token_commitment_hash_mismatch")
		}
	}

	// If tool calls were emitted and this model's tool-call parser grammar is uncovered or unset,
	// classify safely as RULE_UNCOVERED rather than risking a false mismatch on honest miners.
	if len(in.ToolCalls) > 0 && (in.Spec.UncoveredToolCallTemplate || strings.TrimSpace(in.Spec.ToolCallParser) == "" || strings.EqualFold(strings.TrimSpace(in.Spec.ToolCallParser), "none")) {
		return uncovered("uncovered_tool_call_template"), nil
	}

	// 3. Decode raw BPE byte pieces across the entire token vector (Rule 1: multi-byte
	// UTF-8 runes split across adjacent tokens concatenate cleanly at the byte level)
	// while enforcing Rule 3 (stop tokens and stop sequences).
	//
	// Honest-miner protection (dev/D5/TASK.md item 3): every way Nexus's own decoding can
	// disagree with an honest engine -- an id outside the loaded vocabulary, a stop token or
	// stop sequence the profile spec does not describe, special tokens rendered or skipped,
	// SentencePiece leading-space handling, U+FFFD substitution of invalid bytes -- degrades to
	// RULE_UNCOVERED, never SUSPECTED_MISMATCH. SUSPECTED_MISMATCH is kept for the Worker's own
	// contradictions (count, commitment hash) and for decoded content that exceeds the streamed
	// content by more than DecodeMismatchSlackBytes.
	var (
		decoded        []byte // every non-silent token's bytes, special added tokens rendered
		decodedPlain   []byte // special added tokens skipped (skip_special_tokens rendering)
		zeroByteTokens int
		sawSpecial     bool
	)
	vocabLen := uint32(len(in.Spec.VocabRawBytes))
	stopSeqMatchedAtToken := -1
	var matchedStopSeq []byte

	for i, id := range in.GeneratedTokenIDs {
		if id >= vocabLen {
			return uncovered("token_id_outside_billing_vocabulary"), nil
		}
		if in.Spec.StopTokenIDs[id] {
			if i+1 < len(in.GeneratedTokenIDs) {
				return uncovered("tokens_after_stop_token"), nil
			}
			break
		}
		if stopSeqMatchedAtToken >= 0 {
			return uncovered("tokens_after_stop_sequence"), nil
		}
		if in.Spec.SpecialSilentTokens[id] {
			zeroByteTokens++
			continue
		}
		piece := in.Spec.VocabRawBytes[id]
		decoded = append(decoded, piece...)
		if in.Spec.SpecialAddedTokens[id] {
			sawSpecial = true
			zeroByteTokens++
		} else {
			decodedPlain = append(decodedPlain, piece...)
		}
		if len(in.Spec.StopSequences) > 0 {
			for _, seq := range in.Spec.StopSequences {
				if len(seq) > 0 && (bytes.Contains(decoded, seq) || bytes.Contains(decodedPlain, seq)) {
					stopSeqMatchedAtToken = i
					matchedStopSeq = seq
					break
				}
			}
		}
	}

	// Build candidate decoded byte representations: the two special-token renderings, each with
	// the matched stop sequence stripped (Rule 3) and with one SentencePiece leading space removed.
	bases := [][]byte{decoded}
	if sawSpecial {
		bases = append(bases, decodedPlain)
	}
	var candidates [][]byte
	for _, b := range bases {
		candidates = append(candidates, b)
		if stopSeqMatchedAtToken >= 0 && len(matchedStopSeq) > 0 {
			if idx := bytes.Index(b, matchedStopSeq); idx >= 0 {
				candidates = append(candidates, b[:idx])
			}
		}
	}
	for _, c := range append([][]byte(nil), candidates...) {
		if len(c) > 0 && c[0] == ' ' {
			candidates = append(candidates, c[1:])
		}
	}

	// Rule 2: When generation hit MaxOutputTokens, allow 1..3 trailing incomplete UTF-8
	// bytes that a streaming detokenizer withholds or replaces with U+FFFD (\xef\xbf\xbd).
	hitMaxTokens := in.Spec.MaxOutputTokens > 0 && uint64(len(in.GeneratedTokenIDs)) == in.Spec.MaxOutputTokens
	if hitMaxTokens {
		var expanded [][]byte
		for _, cand := range candidates {
			if dangling := incompleteTrailingUTF8Bytes(cand); dangling > 0 {
				trimmed := cand[:len(cand)-dangling]
				expanded = append(expanded, trimmed)
				withReplacement := append(append([]byte(nil), trimmed...), "\xef\xbf\xbd"...)
				expanded = append(expanded, withReplacement)
			}
		}
		candidates = append(candidates, expanded...)
	}

	normInVis := NormalizeCanonicalUTF8Tail(in.VisibleUTF8)
	normInReas := NormalizeCanonicalUTF8Tail(in.ReasoningUTF8)
	expectedStreamForms := buildExpectedStreamForms(normInVis, normInReas, in.Spec)

	matched := false
	var sawUncoveredReason string
	for _, cand := range candidates {
		// A. Direct 3-segment parser match (handles reasoning + tool calls + visible text).
		split, uncov := SplitCanonicalTextSegments(cand, in.Spec)
		if uncov != "" && sawUncoveredReason == "" {
			sawUncoveredReason = uncov
		}
		if uncov == "" {
			if CanonicalTextContentSHA256(split.VisibleUTF8, split.ReasoningUTF8, split.ToolCalls) == canonicalDigest {
				matched = true
				break
			}
			// Qwen3/Hermes templates commonly emit a single layout '\n' between leading visible
			// text and the first <tool_call> block; accept when tool calls and reasoning match
			// and visible differs only by that single trailing layout '\n'.
			if len(split.ToolCalls) > 0 && len(split.VisibleUTF8) > 0 && split.VisibleUTF8[len(split.VisibleUTF8)-1] == '\n' {
				trimmedVis := split.VisibleUTF8[:len(split.VisibleUTF8)-1]
				if CanonicalTextContentSHA256(trimmedVis, split.ReasoningUTF8, split.ToolCalls) == canonicalDigest {
					matched = true
					break
				}
			}
		}

		// B. Direct byte-form match when no tool calls are present.
		if len(in.ToolCalls) == 0 {
			normCand := NormalizeCanonicalUTF8Tail(cand)
			for _, exp := range expectedStreamForms {
				if bytes.Equal(cand, exp) || bytes.Equal(normCand, exp) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
	}

	if !matched {
		// Uncovered template variation (e.g., pre-inserted <think> without StartsInReasoningBlock,
		// reasoning stream without reasoning tags configured, or tool-call markers on a profile
		// without deterministic tool-call grammar) MUST degrade to RULE_UNCOVERED, never SUSPECTED_MISMATCH.
		if sawUncoveredReason != "" {
			return uncovered(sawUncoveredReason), nil
		}
		if len(in.ReasoningUTF8) > 0 && !in.Spec.StartsInReasoningBlock && strings.TrimSpace(in.Spec.ReasoningParser) == "" &&
			len(in.Spec.ReasoningOpenTag) == 0 && len(in.Spec.ReasoningCloseTag) == 0 {
			return uncovered("uncovered_reasoning_template"), nil
		}
		// A decode that is not longer than what was streamed (plus template and decoder slack)
		// cannot be told apart from a Nexus-side decoding difference: no accusation.
		plain := decodedPlain
		if stopSeqMatchedAtToken >= 0 && len(matchedStopSeq) > 0 {
			if idx := bytes.Index(plain, matchedStopSeq); idx >= 0 {
				plain = plain[:idx]
			}
		}
		decodedLen := uint64(len(NormalizeCanonicalUTF8Tail(plain)))
		if decodedLen <= satAddU64(streamedContentBytes(in), decodeMismatchSlack(in)) {
			return uncovered("decoded_tokens_differ_within_decoder_tolerance"), nil
		}
		attested := estimateMatchedPrefixTokens(in.GeneratedTokenIDs, in.Spec, expectedStreamForms)
		return mismatch(attested, "decoded_tokens_exceed_streamed_content")
	}

	// Zero-byte special tokens count toward the claim but leave no trace in the content: a run of
	// them cannot be verified from the stream, so it is not VERIFIED (no usage), and not an accusation.
	if zeroByteTokens > MaxVerifiedZeroByteTokens {
		return uncovered("excess_zero_byte_special_tokens"), nil
	}

	return TextBillingVerifyResult{
		Status:                   BillingCheckStatusVerified,
		AnomalyClass:             BillingAnomalyUnspecified,
		VerifiedCompletionTokens: uint64(len(in.GeneratedTokenIDs)),
		HasVerifiedCompletion:    true,
		AttestedBillingUnits:     uint64(len(in.GeneratedTokenIDs)),
		CanonicalContentSHA256:   canonicalDigest,
		AttestedBillingDigest:    [32]byte{},
		RuleVersion:              ruleVersion,
	}, nil
}

// DecodeMismatchSlackBytes is the byte allowance between decoded tokens and the streamed content
// within which a mismatch is attributed to template or decoder differences (RULE_UNCOVERED) rather
// than to the Worker (SUSPECTED_MISMATCH); each tool call adds DecodeMismatchSlackPerToolCallBytes
// for its JSON wrapper and tags.
const (
	DecodeMismatchSlackBytes            uint64 = 64
	DecodeMismatchSlackPerToolCallBytes uint64 = 96
	// MaxVerifiedZeroByteTokens bounds the silent or special tokens a VERIFIED sequence may hold.
	MaxVerifiedZeroByteTokens = 8
)

func streamedContentBytes(in TextBillingVerifyInput) uint64 {
	n := uint64(len(NormalizeCanonicalUTF8Tail(in.VisibleUTF8))) + uint64(len(NormalizeCanonicalUTF8Tail(in.ReasoningUTF8)))
	for _, tc := range in.ToolCalls {
		n += uint64(len(tc.Name)) + uint64(len(tc.Arguments))
	}
	return n
}

func decodeMismatchSlack(in TextBillingVerifyInput) uint64 {
	slack := DecodeMismatchSlackBytes + uint64(len(in.ToolCalls))*DecodeMismatchSlackPerToolCallBytes
	if in.Spec != nil {
		slack += 2 * uint64(len(in.Spec.ReasoningOpenTag)+len(in.Spec.ReasoningCloseTag)+len(in.Spec.ToolCallOpenTag)+len(in.Spec.ToolCallCloseTag))
		slack += 2 * uint64(len("<think></think>"))
	}
	return slack
}

func buildExpectedStreamForms(visible, reasoning []byte, spec *BillingTemplateSpecV1) [][]byte {
	openTag := []byte("<think>")
	closeTag := []byte("</think>")
	hasExplicitTags := spec != nil && (len(spec.ReasoningOpenTag) > 0 || len(spec.ReasoningCloseTag) > 0)
	if spec != nil && len(spec.ReasoningOpenTag) > 0 {
		openTag = spec.ReasoningOpenTag
	}
	if spec != nil && len(spec.ReasoningCloseTag) > 0 {
		closeTag = spec.ReasoningCloseTag
	}
	implicitStart := spec != nil && (spec.StartsInReasoningBlock ||
		strings.EqualFold(strings.TrimSpace(spec.ReasoningParser), "qwen3") ||
		strings.EqualFold(strings.TrimSpace(spec.ReasoningParser), "qwen3@1") ||
		strings.EqualFold(strings.TrimSpace(spec.ReasoningParser), "glm47") ||
		strings.EqualFold(strings.TrimSpace(spec.ReasoningParser), "glm47@1"))

	if len(reasoning) == 0 {
		forms := [][]byte{visible}
		if hasExplicitTags || implicitStart {
			for _, sep := range [][]byte{nil, []byte("\n"), []byte("\n\n")} {
				forms = append(forms, bytes.Join([][]byte{openTag, closeTag, sep, visible}, nil))
				forms = append(forms, bytes.Join([][]byte{openTag, []byte("\n\n"), closeTag, sep, visible}, nil))
				if implicitStart {
					forms = append(forms, bytes.Join([][]byte{closeTag, sep, visible}, nil))
					forms = append(forms, bytes.Join([][]byte{[]byte("\n"), closeTag, sep, visible}, nil))
				}
			}
		}
		return forms
	}

	var forms [][]byte
	if hasExplicitTags || implicitStart {
		for _, rLead := range [][]byte{nil, []byte("\n")} {
			for _, rTail := range [][]byte{nil, []byte("\n")} {
				for _, sep := range [][]byte{nil, []byte("\n"), []byte("\n\n")} {
					var withOpen bytes.Buffer
					withOpen.Write(openTag)
					withOpen.Write(rLead)
					withOpen.Write(reasoning)
					withOpen.Write(rTail)
					withOpen.Write(closeTag)
					withOpen.Write(sep)
					withOpen.Write(visible)
					forms = append(forms, withOpen.Bytes())

					if implicitStart {
						var noOpen bytes.Buffer
						noOpen.Write(rLead)
						noOpen.Write(reasoning)
						noOpen.Write(rTail)
						noOpen.Write(closeTag)
						noOpen.Write(sep)
						noOpen.Write(visible)
						forms = append(forms, noOpen.Bytes())
					}
				}
			}
		}
	}
	return forms
}

// incompleteTrailingUTF8Bytes returns 1..3 when b is not valid UTF-8 and ends with a legal
// RFC 3629 truncated multi-byte UTF-8 prefix sequence whose preceding bytes are valid UTF-8,
// or 0 otherwise (enforcing overlong and surrogate second-byte bounds: 0xC2..0xDF, 0xE0 second
// >= 0xA0, 0xED second <= 0x9F, 0xF0 second >= 0x90, 0xF4 second <= 0x8F).
func incompleteTrailingUTF8Bytes(b []byte) int {
	n := len(b)
	if n == 0 || utf8.Valid(b) {
		return 0
	}
	maxBack := 3
	if n < maxBack {
		maxBack = n
	}
	for back := 1; back <= maxBack; back++ {
		leadIdx := n - back
		lead := b[leadIdx]
		var need int
		switch {
		case lead >= 0xC2 && lead <= 0xDF:
			need = 2
		case lead >= 0xE0 && lead <= 0xEF:
			need = 3
		case lead >= 0xF0 && lead <= 0xF4:
			need = 4
		default:
			if lead&0xC0 == 0x80 {
				continue
			}
			return 0
		}
		if back >= need || !utf8.Valid(b[:leadIdx]) {
			return 0
		}
		for k := leadIdx + 1; k < n; k++ {
			if b[k]&0xC0 != 0x80 {
				return 0
			}
		}
		if back >= 2 {
			second := b[leadIdx+1]
			switch lead {
			case 0xE0:
				if second < 0xA0 {
					return 0
				}
			case 0xED:
				if second > 0x9F {
					return 0
				}
			case 0xF0:
				if second < 0x90 {
					return 0
				}
			case 0xF4:
				if second > 0x8F {
					return 0
				}
			}
		}
		return back
	}
	return 0
}

func estimateMatchedPrefixTokens(ids []uint32, spec *BillingTemplateSpecV1, targets [][]byte) uint64 {
	if len(targets) == 0 || spec == nil {
		return 0
	}
	longestTarget := 0
	for _, t := range targets {
		if len(t) > longestTarget {
			longestTarget = len(t)
		}
	}
	var cur []byte
	var count uint64
	for _, id := range ids {
		if int(id) >= len(spec.VocabRawBytes) {
			break
		}
		if spec.StopTokenIDs[id] {
			break
		}
		piece := spec.VocabRawBytes[id]
		next := append(cur, piece...)
		if len(next) > longestTarget {
			break
		}
		prefixOK := false
		for _, t := range targets {
			if len(next) <= len(t) && bytes.Equal(t[:len(next)], next) {
				prefixOK = true
				break
			}
		}
		if !prefixOK {
			break
		}
		cur = next
		count++
	}
	return count
}

// PromptTokensUpperBoundInput configures deterministic prompt_tokens upper-bound verification
// (C6 §3.2 C6-03 & D5 Issue 5: missing input byte count -> RULE_UNCOVERED; VLM image quota).
type PromptTokensUpperBoundInput struct {
	ReportedPromptTokens    uint64
	HasCanonicalPromptBytes bool
	CanonicalPromptBytes    uint64
	TemplateOverheadTokens  uint64
	ImageCount              uint64
	MaxTokensPerImage       uint64
	MaxContextTokens        uint64
	// HasTemplateSpec is false when the Builder holds no vocabulary/template spec for the
	// profile: the bound cannot be trusted, so the result is RULE_UNCOVERED.
	HasTemplateSpec bool
	// Images holds one entry per image in the request: the patch_tokens the request states for it,
	// or 0 when it states none. Each image is allowed ImageTokenAllowance(Spec, entry).
	Images []uint64
	// Spec supplies the model's image token algorithm and per-image ceiling (nil: defaults).
	Spec *BillingTemplateSpecV1
	// UncountedMedia is true when the input references video or audio whose token count the
	// Builder cannot bound: RULE_UNCOVERED.
	UncountedMedia bool
	// ToolsPresent is true when the request carries tool definitions or tool-call history (tools,
	// functions, assistant tool_calls, tool-role messages). Chat templates render these with a
	// preamble and per-argument markup whose token cost has no fixed bound, so prompt_tokens above
	// the bound are RULE_UNCOVERED, not an accusation -- up to the tool hard bound (ToolJSONBytes).
	ToolsPresent bool
	// ToolJSONBytes is the raw byte length of the tool-related JSON in the order input (tool and
	// function definitions, assistant tool_calls / function_call, tool-, function- and ipython-role
	// messages, Responses function_call(_output) items); for an input the Builder only scanned for
	// markers it is the whole input's byte length. With ToolsPresent, prompt_tokens above the bound
	// but within the tool hard bound (bound + ToolJSONBytes + ToolHardBoundPreambleTokens) are
	// RULE_UNCOVERED; above it they are SUSPECTED_MISMATCH (PromptOverToolHardBoundReason). The
	// hard bound is deliberately loose: the payload bytes already count the tool JSON once, so it
	// allows the tool JSON a second time (re-serialized definitions, per-argument markup) plus a
	// fixed tool preamble on top of the profile's template allowance. It caps over-reporting on
	// tool requests; it is not a tight bound.
	ToolJSONBytes uint64
}

// PromptOverBoundWithToolsReason is the RULE_UNCOVERED reason for prompt_tokens above the bound of
// a request carrying tool definitions or tool-call history, within the tool hard bound.
const PromptOverBoundWithToolsReason = "prompt_tokens_over_bound_with_tools"

// PromptOverToolHardBoundReason is the SUSPECTED_MISMATCH reason for prompt_tokens of a request
// carrying tools above the tool hard bound: the upper bound plus the tool JSON's byte length plus
// ToolHardBoundPreambleTokens.
const PromptOverToolHardBoundReason = "prompt_tokens_exceeds_tool_hard_bound"

// ToolHardBoundPreambleTokens is the fixed part of the tool hard bound: the tool-use instructions a
// chat template inserts once when tools are present, independent of the tool JSON's size. Measured
// (D5 round 5, Hugging Face chat templates): one parameterless tool `{"type":"function",
// "function":{"name":"f"}}` (45 bytes) puts Qwen3.8-27B 167 tokens and Qwen3.5 129 tokens over the
// payload bytes, more than upper + tool JSON bytes allows when the template allowance is the 64
// default. 256 covers that with room; it only loosens the cap on over-reporting, which is unpriced.
const ToolHardBoundPreambleTokens = 256

// EffectivePromptTemplateOverheadTokens is the template allowance of the prompt-token upper bound:
// the Builder-configured value (DefaultPromptTemplateOverheadTokens when 0), raised to the
// profile spec's PromptOverheadTokens when that is larger.
func EffectivePromptTemplateOverheadTokens(configured uint64, spec *BillingTemplateSpecV1) uint64 {
	overhead := configured
	if overhead == 0 {
		overhead = DefaultPromptTemplateOverheadTokens
	}
	if spec != nil && spec.PromptOverheadTokens > overhead {
		overhead = spec.PromptOverheadTokens
	}
	return overhead
}

// Image token algorithms a BillingTemplateSpecV1 may declare.
const (
	ImageTokensMaxPatchOrCeiling = "max_patch_or_ceiling"
	ImageTokensFixed             = "fixed"
	ImageTokensTiles             = "tiles"
	ImageTokensPatch             = "patch"
)

// ImageTokenAllowance is the prompt tokens one image may account for under spec's declared image
// token algorithm; statedPatchTokens is the request's patch_tokens for it (0 when unstated). The
// default (no or unknown algorithm) is max(patch_tokens, per-image ceiling), the ceiling being the
// spec's MaxTokensPerImage or DefaultMaxTokensPerImage: a model counting more tokens per image
// than the gateway's Qwen-style patch formula (LLaVA's fixed 576, InternVL's tiles) is never
// read as over-reporting.
func ImageTokenAllowance(spec *BillingTemplateSpecV1, statedPatchTokens uint64) uint64 {
	ceiling := DefaultMaxTokensPerImage
	algo := ""
	if spec != nil {
		if spec.MaxTokensPerImage > 0 {
			ceiling = spec.MaxTokensPerImage
		}
		algo = strings.ToLower(strings.TrimSpace(spec.ImageTokenAlgorithm))
	}
	switch algo {
	case ImageTokensFixed:
		if spec.ImageFixedTokens > 0 {
			return spec.ImageFixedTokens
		}
		return ceiling
	case ImageTokensTiles:
		if spec.ImageMaxTiles > 0 && spec.ImageTokensPerTile > 0 {
			return satMulU64(spec.ImageMaxTiles, spec.ImageTokensPerTile)
		}
		return ceiling
	case ImageTokensPatch:
		if statedPatchTokens > 0 {
			return statedPatchTokens
		}
		return ceiling
	default:
		if statedPatchTokens > ceiling {
			return statedPatchTokens
		}
		return ceiling
	}
}

// PromptTokensCheckResult captures the deterministic upper-bound check on engine-reported
// prompt_tokens (C6 §3.2 C6-03).
type PromptTokensCheckResult struct {
	Verified             bool
	VerifiedPromptTokens uint64
	UpperBound           uint64
	// ToolHardBound is UpperBound + ToolJSONBytes + ToolHardBoundPreambleTokens, set when a request
	// with tools exceeded UpperBound.
	ToolHardBound         uint64
	MultimodalExtraTokens uint64
	Status                uint32
	AnomalyClass          uint32
	Reason                string
}

func satAddU64(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func satMulU64(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
}

// CheckPromptTokensUpperBoundWithOptions validates engine-reported prompt_tokens against a
// deterministic byte + multimodal upper bound. When HasCanonicalPromptBytes is false (e.g.,
// missing input byte observation after restart), it returns PENDING + RULE_UNCOVERED rather
// than accusing an honest miner with a 64-token bound.
func CheckPromptTokensUpperBoundWithOptions(in PromptTokensUpperBoundInput) PromptTokensCheckResult {
	if !in.HasTemplateSpec {
		return PromptTokensCheckResult{
			Status:       BillingCheckStatusPending,
			AnomalyClass: BillingAnomalyRuleUncovered,
			Reason:       "missing_billing_template_spec",
		}
	}
	if in.UncountedMedia {
		return PromptTokensCheckResult{
			Status:       BillingCheckStatusPending,
			AnomalyClass: BillingAnomalyRuleUncovered,
			Reason:       "multimodal_media_not_counted",
		}
	}
	if !in.HasCanonicalPromptBytes {
		return PromptTokensCheckResult{
			Verified:     false,
			Status:       BillingCheckStatusPending,
			AnomalyClass: BillingAnomalyRuleUncovered,
			Reason:       "missing_observed_input_bytes",
		}
	}
	overhead := EffectivePromptTemplateOverheadTokens(in.TemplateOverheadTokens, in.Spec)
	perImg := in.MaxTokensPerImage
	if perImg == 0 {
		perImg = DefaultMaxTokensPerImage
	}
	multimodalExtra := satMulU64(in.ImageCount, perImg)
	for _, stated := range in.Images {
		multimodalExtra = satAddU64(multimodalExtra, ImageTokenAllowance(in.Spec, stated))
	}
	upper := satAddU64(satAddU64(in.CanonicalPromptBytes, overhead), multimodalExtra)
	if in.MaxContextTokens > 0 && upper > in.MaxContextTokens {
		upper = in.MaxContextTokens
	}
	if (in.CanonicalPromptBytes > 0 || in.ImageCount > 0 || len(in.Images) > 0) && in.ReportedPromptTokens == 0 {
		return PromptTokensCheckResult{
			Verified:              false,
			UpperBound:            upper,
			MultimodalExtraTokens: multimodalExtra,
			Status:                BillingCheckStatusPending,
			AnomalyClass:          BillingAnomalySuspectedMismatch,
			Reason:                "zero_prompt_tokens_for_nonempty_input",
		}
	}
	if in.ReportedPromptTokens > upper && in.ToolsPresent {
		// D5 round 5 (new 4): tool rendering has no fixed bound, but it is loosely bounded by the
		// tool JSON itself and a fixed tool preamble. Over that the report is still an accusation.
		hard := satAddU64(satAddU64(upper, in.ToolJSONBytes), ToolHardBoundPreambleTokens)
		if in.ReportedPromptTokens > hard {
			return PromptTokensCheckResult{
				Verified:              false,
				UpperBound:            upper,
				ToolHardBound:         hard,
				MultimodalExtraTokens: multimodalExtra,
				Status:                BillingCheckStatusPending,
				AnomalyClass:          BillingAnomalySuspectedMismatch,
				Reason:                PromptOverToolHardBoundReason,
			}
		}
		return PromptTokensCheckResult{
			Verified:              false,
			UpperBound:            upper,
			ToolHardBound:         hard,
			MultimodalExtraTokens: multimodalExtra,
			Status:                BillingCheckStatusPending,
			AnomalyClass:          BillingAnomalyRuleUncovered,
			Reason:                PromptOverBoundWithToolsReason,
		}
	}
	if in.ReportedPromptTokens > upper {
		return PromptTokensCheckResult{
			Verified:              false,
			UpperBound:            upper,
			MultimodalExtraTokens: multimodalExtra,
			Status:                BillingCheckStatusPending,
			AnomalyClass:          BillingAnomalySuspectedMismatch,
			Reason:                "prompt_tokens_exceeds_byte_upper_bound",
		}
	}
	return PromptTokensCheckResult{
		Verified:              true,
		VerifiedPromptTokens:  in.ReportedPromptTokens,
		UpperBound:            upper,
		MultimodalExtraTokens: multimodalExtra,
		Status:                BillingCheckStatusVerified,
		AnomalyClass:          BillingAnomalyUnspecified,
	}
}

// CheckPromptTokensUpperBound validates engine-reported prompt_tokens when canonicalPromptBytes
// was observed (HasCanonicalPromptBytes: true, ImageCount: 0).
func CheckPromptTokensUpperBound(
	reportedPromptTokens uint64,
	canonicalPromptBytes uint64,
	templateOverheadTokens uint64,
	maxContextTokens uint64,
) PromptTokensCheckResult {
	return CheckPromptTokensUpperBoundWithOptions(PromptTokensUpperBoundInput{
		ReportedPromptTokens:    reportedPromptTokens,
		HasTemplateSpec:         true,
		HasCanonicalPromptBytes: true,
		CanonicalPromptBytes:    canonicalPromptBytes,
		TemplateOverheadTokens:  templateOverheadTokens,
		MaxContextTokens:        maxContextTokens,
	})
}
