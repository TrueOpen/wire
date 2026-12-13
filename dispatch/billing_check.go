package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Domains and transport headers for C6/D5 off-chain billing verification.
const (
	DomainBillingAttestV2        = "TRUEOPEN_BILLING_ATTEST_V2"
	DomainWorkerBillingMetaV1    = "TRUEOPEN_WORKER_BILLING_META_V1"
	DomainInputTokenIDsV1        = "TRUEOPEN_INPUT_TOKEN_IDS_V1"
	DomainGeneratedTokenIDsV1    = "TRUEOPEN_GENERATED_TOKEN_IDS_V1"
	DomainCanonicalTextContentV1 = "TRUEOPEN_CANONICAL_TEXT_CONTENT_V1"

	// MaxTokenIDCountV1 matches cortex/internal/nodewire.MaxTokenIDCountV1.
	MaxTokenIDCountV1 = 8_388_607

	// MaxInlineHeaderTokenIDs bounds the number of uint32 token IDs sent inline
	// in an off-chain HTTP/Connect request header (8,192 tokens = 32,772 raw bytes,
	// ~43.7 KiB base64url). Larger sequences use the dedicated off-chain
	// POST /v1/billing/worker-meta/{task_id} endpoint.
	MaxInlineHeaderTokenIDs = 8_192

	// DefaultBillingRuleVersion is the initial rule version for TRUEOPEN_BILLING_ATTEST_V2.
	DefaultBillingRuleVersion uint32 = 1

	// DefaultPromptTemplateOverheadTokens is the conservative chat-template BPE token
	// allowance added to the byte length of the canonical prompt payload when checking
	// engine-reported prompt_tokens (C6 §3.2 C6-03).
	DefaultPromptTemplateOverheadTokens uint64 = 64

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
const (
	BillingUnitUnspecified       uint32 = 0
	BillingUnitTextOutputTokens  uint32 = 1
	BillingUnitAudioDurationUnits uint32 = 2
	BillingUnitMediaSpecUnits    uint32 = 3
)

var (
	ErrBillingAttestation = errors.New("dispatch: invalid billing attestation parameters")
	ErrTokenIDsEncoding   = errors.New("dispatch: invalid token IDs artifact")
	ErrWorkerBillingMeta  = errors.New("dispatch: invalid worker billing metadata proof")
)

// WorkerBillingMetadataProofV1 is signed by the assigned Cortex Worker's service key
// to authenticate pre-chain / off-chain (prompt_tokens, generated_token_ids, measured_audio_duration_ms)
// delivered to Nexus right after stream Fin or alongside receipt submission.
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
//   - status == PENDING (2) && anomalyClass == SUSPECTED_MISMATCH (1): computes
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
type CanonicalToolCall struct {
	Index     uint32
	ID        string
	Type      string
	Name      string
	Arguments []byte
}

// CanonicalTextAccumulator collects pure normalized text output across arbitrary
// streaming chunk boundaries so that CanonicalContentSHA256 depends solely on the
// logical visible text, reasoning text, and tool-call payloads (C6 §2.1 N-11).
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

// CanonicalTextContentSHA256 computes the C6 §2.1 N-11 canonical content digest
// from pure normalized visible UTF-8, reasoning UTF-8, and ordered tool calls,
// completely invariant to SSE chunking and timestamps.
func CanonicalTextContentSHA256(visibleUTF8, reasoningUTF8 []byte, toolCalls []CanonicalToolCall) [32]byte {
	var toolsFrame []byte
	if len(toolCalls) > 0 {
		ordered := append([]CanonicalToolCall(nil), toolCalls...)
		sort.Slice(ordered, func(i, j int) bool { return ordered[i].Index < ordered[j].Index })
		parts := make([][]byte, 0, len(ordered))
		for _, tc := range ordered {
			parts = append(parts, FieldFrame(
				Uint32(tc.Index),
				[]byte(tc.ID),
				[]byte(tc.Type),
				[]byte(tc.Name),
				tc.Arguments,
			))
		}
		toolsFrame = FieldFrame(parts...)
	}
	return sha256.Sum256(FieldFrame(visibleUTF8, reasoningUTF8, toolsFrame))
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
	// UncoveredToolCallTemplate indicates that tool-call grammar tokens for this profile
	// are not deterministically invertible to CanonicalToolCall bytes; when tool calls are
	// present in the stream, verification degrades safely to PENDING + RULE_UNCOVERED (C6 §2.1).
	UncoveredToolCallTemplate bool
	// RuleVersion enters TRUEOPEN_BILLING_ATTEST_V2 (defaults to DefaultBillingRuleVersion when 0).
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
// the streamed canonical normalized content bytes under C6 §2.2 Rules 1-3.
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
		// Off-chain token ID metadata was not attached; rule cannot verify inline.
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

	// If tool calls were emitted and this model's tool-call parser grammar is uncovered,
	// classify as RULE_UNCOVERED rather than risking a false mismatch on honest miners.
	if len(in.ToolCalls) > 0 && in.Spec.UncoveredToolCallTemplate {
		return uncovered("uncovered_tool_call_template"), nil
	}

	// 3. Decode raw BPE byte pieces across the entire token vector (Rule 1: multi-byte
	// UTF-8 runes split across adjacent tokens concatenate cleanly at the byte level)
	// while enforcing Rule 3 (stop tokens and stop sequences).
	var decoded []byte
	vocabLen := uint32(len(in.Spec.VocabRawBytes))
	stopSeqMatchedAtToken := -1
	var matchedStopSeq []byte

	for i, id := range in.GeneratedTokenIDs {
		if id >= vocabLen {
			return mismatch(uint64(i), "token_id_out_of_vocab")
		}
		if in.Spec.StopTokenIDs[id] {
			// Rule 3: The stop token itself is billable, but any trailing tokens AFTER
			// an EOS/stop token are post-stop padding / inflation and are rejected.
			if i+1 < len(in.GeneratedTokenIDs) {
				return mismatch(uint64(i+1), "trailing_tokens_after_stop_token")
			}
			break
		}
		if in.Spec.SpecialSilentTokens[id] {
			continue
		}
		piece := in.Spec.VocabRawBytes[id]
		decoded = append(decoded, piece...)

		if stopSeqMatchedAtToken < 0 && len(in.Spec.StopSequences) > 0 {
			for _, seq := range in.Spec.StopSequences {
				if len(seq) > 0 && bytes.Contains(decoded, seq) {
					stopSeqMatchedAtToken = i
					matchedStopSeq = seq
					break
				}
			}
		} else if stopSeqMatchedAtToken >= 0 {
			// Additional tokens generated AFTER a stop sequence was already completed!
			return mismatch(uint64(stopSeqMatchedAtToken+1), "trailing_tokens_after_stop_sequence")
		}
	}

	// Build candidate decoded byte representations after applying Rule 3 stop-sequence stripping.
	candidates := [][]byte{decoded}
	if stopSeqMatchedAtToken >= 0 && len(matchedStopSeq) > 0 {
		if idx := bytes.Index(decoded, matchedStopSeq); idx >= 0 {
			candidates = append(candidates, decoded[:idx])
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

	// Build acceptable streamed canonical representations (supporting pure visible text
	// as well as reasoning + visible text with or without template <think> tags).
	expectedStreamForms := buildExpectedStreamForms(in.VisibleUTF8, in.ReasoningUTF8, in.Spec)

	matched := false
	for _, cand := range candidates {
		for _, exp := range expectedStreamForms {
			if bytes.Equal(cand, exp) {
				matched = true
				break
			}
		}
		if matched {
			break
		}
	}

	if !matched {
		attested := estimateMatchedPrefixTokens(in.GeneratedTokenIDs, in.Spec, expectedStreamForms)
		return mismatch(attested, "decoded_tokens_mismatch_canonical_content")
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

func buildExpectedStreamForms(visible, reasoning []byte, spec *BillingTemplateSpecV1) [][]byte {
	if len(reasoning) == 0 {
		if spec != nil && len(spec.ReasoningOpenTag) > 0 && len(spec.ReasoningCloseTag) > 0 {
			// Empty reasoning block tags may still appear in raw model tokens.
			emptyThink := bytes.Join([][]byte{spec.ReasoningOpenTag, spec.ReasoningCloseTag, visible}, nil)
			emptyThinkNL := bytes.Join([][]byte{spec.ReasoningOpenTag, spec.ReasoningCloseTag, []byte("\n\n"), visible}, nil)
			return [][]byte{visible, emptyThink, emptyThinkNL}
		}
		return [][]byte{visible}
	}
	forms := [][]byte{
		append(append([]byte(nil), reasoning...), visible...),
	}
	openTag := []byte("<think>")
	closeTag := []byte("</think>")
	if spec != nil && len(spec.ReasoningOpenTag) > 0 {
		openTag = spec.ReasoningOpenTag
	}
	if spec != nil && len(spec.ReasoningCloseTag) > 0 {
		closeTag = spec.ReasoningCloseTag
	}
	for _, sep := range [][]byte{nil, []byte("\n"), []byte("\n\n")} {
		var buf bytes.Buffer
		buf.Write(openTag)
		buf.Write(reasoning)
		buf.Write(closeTag)
		buf.Write(sep)
		buf.Write(visible)
		forms = append(forms, buf.Bytes())
	}
	return forms
}

// incompleteTrailingUTF8Bytes returns 1..3 when b ends with a truncated multi-byte
// UTF-8 sequence (e.g., 2 bytes of a 3-byte CJK rune or 1..3 bytes of a 4-byte emoji),
// or 0 if b ends on a complete rune boundary or invalid non-prefix bytes.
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
		lead := b[n-back]
		var need int
		switch {
		case lead&0xE0 == 0xC0 && lead >= 0xC2:
			need = 2
		case lead&0xF0 == 0xE0:
			need = 3
		case lead&0xF8 == 0xF0 && lead <= 0xF4:
			need = 4
		default:
			if lead&0xC0 == 0x80 {
				continue
			}
			return 0
		}
		if back < need && utf8.Valid(b[:n-back]) {
			// Verify all trailing bytes after lead are valid UTF-8 continuation bytes (10xxxxxx).
			allCont := true
			for k := n - back + 1; k < n; k++ {
				if b[k]&0xC0 != 0x80 {
					allCont = false
					break
				}
			}
			if allCont {
				return back
			}
		}
		return 0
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

// PromptTokensCheckResult captures the deterministic upper-bound check on engine-reported
// prompt_tokens (C6 §3.2 C6-03).
type PromptTokensCheckResult struct {
	Verified             bool
	VerifiedPromptTokens uint64
	UpperBound           uint64
	Status               uint32
	AnomalyClass         uint32
	Reason               string
}

// CheckPromptTokensUpperBound validates engine-reported prompt_tokens against a deterministic
// byte-level upper bound without requiring full server-side prompt retokenization.
func CheckPromptTokensUpperBound(
	reportedPromptTokens uint64,
	canonicalPromptBytes uint64,
	templateOverheadTokens uint64,
	maxContextTokens uint64,
) PromptTokensCheckResult {
	if templateOverheadTokens == 0 {
		templateOverheadTokens = DefaultPromptTemplateOverheadTokens
	}
	if canonicalPromptBytes > 0 && reportedPromptTokens == 0 {
		return PromptTokensCheckResult{
			Verified:     false,
			UpperBound:   canonicalPromptBytes + templateOverheadTokens,
			Status:       BillingCheckStatusPending,
			AnomalyClass: BillingAnomalySuspectedMismatch,
			Reason:       "zero_prompt_tokens_for_nonempty_input",
		}
	}
	upper := canonicalPromptBytes + templateOverheadTokens
	if upper < canonicalPromptBytes { // overflow guard
		upper = ^uint64(0)
	}
	if maxContextTokens > 0 && upper > maxContextTokens {
		upper = maxContextTokens
	}
	if reportedPromptTokens > upper {
		return PromptTokensCheckResult{
			Verified:     false,
			UpperBound:   upper,
			Status:       BillingCheckStatusPending,
			AnomalyClass: BillingAnomalySuspectedMismatch,
			Reason:       "prompt_tokens_exceeds_byte_upper_bound",
		}
	}
	return PromptTokensCheckResult{
		Verified:             true,
		VerifiedPromptTokens: reportedPromptTokens,
		UpperBound:           upper,
		Status:               BillingCheckStatusVerified,
		AnomalyClass:         BillingAnomalyUnspecified,
	}
}
