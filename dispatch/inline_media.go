package dispatch

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"unicode/utf8"
)

// Inline small-multimedia streaming parameters and transport headers (TASKS.md:47, D5/TASK.md:14).
const (
	// DefaultInlineOutputMaxBytes (0) disables inline multimedia streaming by default.
	DefaultInlineOutputMaxBytes uint64 = 0
	// RecommendedInlineOutputMaxBytes (2 MiB) is the default limit when inline multimedia
	// direct streaming is enabled: outputs <= 2 MiB stream directly Cortex -> Nexus -> API
	// with on-the-fly SHA-256 verification and zero chain-block wait.
	RecommendedInlineOutputMaxBytes uint64 = 2 << 20
	// MaxInlineOutputBytes (16 MiB) is the protocol safety ceiling for inline media delivery.
	MaxInlineOutputBytes uint64 = 16 << 20

	// DomainInlineMediaDeliveryV1 is the H_FIELDS_V1 signing domain of InlineMediaDeliveryProofV1.
	DomainInlineMediaDeliveryV1 = "TRUEOPEN_INLINE_MEDIA_DELIVERY_V1"

	// HTTP headers and chunked trailer for POST/GET /v1/media/inline/{session_id}/{task_id}.
	InlineMediaProofHeader      = "Trueopen-Inline-Media-Proof"
	InlineMediaOutputHashHeader = "Trueopen-Inline-Output-Hash"
	InlineMediaOutputSizeHeader = "Trueopen-Inline-Output-Size"
	InlineMediaTaskHashHeader   = "Trueopen-Inline-Task-Hash"
	// InlineMediaOutputChunkSignatureHeader carries, in hex, the Worker's 64-byte service-key
	// signature over OutputChunkDigest(chain, task_hash, dispatch_ticket_hash, 0, output_hash) for
	// the file delivered inline. It is the Worker statement the chain's evidence check verifies, so a
	// Builder relays it unchanged with the file. Optional on upload unless the Builder requires it.
	InlineMediaOutputChunkSignatureHeader = "Trueopen-Inline-Output-Chunk-Signature"
	InlineMediaVerifyTrailer              = "Trueopen-Inline-Verify-Status"

	InlineMediaVerifyStatusOK = "ok"
)

var (
	ErrInlineMediaProof         = errors.New("dispatch: invalid inline media delivery proof")
	ErrInlineOutputHashMismatch = errors.New("dispatch: inline media sha256 mismatch")
	ErrInlineOutputSizeMismatch = errors.New("dispatch: inline media byte length mismatch")
	ErrInlineOutputSizeExceeded = errors.New("dispatch: inline media exceeds InlineOutputMaxBytes")
)

// InlineMediaDeliveryProofV1 is signed by the assigned Cortex Worker's service key when
// streaming a generated multimedia output (<= InlineOutputMaxBytes) inline to Nexus immediately
// upon generation completion without waiting for on-chain dispatch or receipt block inclusion.
type InlineMediaDeliveryProofV1 struct {
	ChainID                   string   `json:"chain_id"`
	SessionID                 string   `json:"session_id"`
	TaskID                    string   `json:"task_id"`
	TaskHash                  string   `json:"task_hash"`
	DispatchTicketHash        string   `json:"dispatch_ticket_hash"`
	WorkerOperatorAddress     string   `json:"worker_operator_address"`
	ServiceAuthorizationNonce uint64   `json:"service_authorization_nonce"`
	MediaType                 string   `json:"media_type"`
	OutputHash                string   `json:"output_hash"`
	OutputSizeBytes           uint64   `json:"output_size_bytes"`
	WorkUnits                 uint64   `json:"work_units"`
	AnchorRoot                string   `json:"anchor_root"`
	OpeningSizeBytes          uint64   `json:"opening_size_bytes"`
	OutputFilePath            []string `json:"output_file_path"`
	MeasuredAudioDurationMS   uint64   `json:"measured_audio_duration_ms,omitempty"`
	ServiceSignature          string   `json:"service_signature"`
}

// ParseHexHash32 decodes a 32-byte hex digest with or without a leading 0x/0X prefix.
func ParseHexHash32(raw string) ([32]byte, error) {
	var out [32]byte
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "0x"), "0X")
	if len(clean) != 64 {
		return out, fmt.Errorf("expected 64 hex chars, got %d", len(clean))
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("invalid 32-byte hex digest")
	}
	copy(out[:], b)
	return out, nil
}

// SigningDigest validates the proof fields (excluding ServiceSignature) and computes
// the canonical 32-byte H_FIELDS_V1 signing digest under DomainInlineMediaDeliveryV1.
func (p InlineMediaDeliveryProofV1) SigningDigest() ([32]byte, error) {
	if strings.TrimSpace(p.ChainID) == "" || !utf8.ValidString(p.ChainID) {
		return [32]byte{}, fmt.Errorf("%w: empty or invalid chain_id", ErrInlineMediaProof)
	}
	if strings.TrimSpace(p.SessionID) == "" || !utf8.ValidString(p.SessionID) {
		return [32]byte{}, fmt.Errorf("%w: empty or invalid session_id", ErrInlineMediaProof)
	}
	if strings.TrimSpace(p.MediaType) == "" || !utf8.ValidString(p.MediaType) {
		return [32]byte{}, fmt.Errorf("%w: empty or invalid media_type", ErrInlineMediaProof)
	}
	workerBytes, err := AddressBytes(strings.TrimSpace(p.WorkerOperatorAddress))
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: worker_operator_address: %v", ErrInlineMediaProof, err)
	}
	taskID, err := ParseHexHash32(p.TaskID)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: task_id: %v", ErrInlineMediaProof, err)
	}
	taskHash, err := ParseHexHash32(p.TaskHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: task_hash: %v", ErrInlineMediaProof, err)
	}
	ticketHash, err := ParseHexHash32(p.DispatchTicketHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: dispatch_ticket_hash: %v", ErrInlineMediaProof, err)
	}
	outputHash, err := ParseHexHash32(p.OutputHash)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: output_hash: %v", ErrInlineMediaProof, err)
	}
	anchorRoot, err := ParseHexHash32(p.AnchorRoot)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: anchor_root: %v", ErrInlineMediaProof, err)
	}
	if p.OutputSizeBytes == 0 || p.OutputSizeBytes > MaxInlineOutputBytes {
		return [32]byte{}, fmt.Errorf("%w: output_size_bytes %d out of range 1..%d", ErrInlineMediaProof, p.OutputSizeBytes, MaxInlineOutputBytes)
	}
	if len(p.OutputFilePath) == 0 || len(p.OutputFilePath) > 64 {
		return [32]byte{}, fmt.Errorf("%w: output_file_path count %d out of range 1..64", ErrInlineMediaProof, len(p.OutputFilePath))
	}
	pathParts := make([][]byte, 0, len(p.OutputFilePath))
	for i, item := range p.OutputFilePath {
		h, pErr := ParseHexHash32(item)
		if pErr != nil {
			return [32]byte{}, fmt.Errorf("%w: output_file_path[%d]: %v", ErrInlineMediaProof, i, pErr)
		}
		cp := make([]byte, 32)
		copy(cp, h[:])
		pathParts = append(pathParts, cp)
	}

	return HashFields(
		DomainInlineMediaDeliveryV1,
		[]byte(p.ChainID),
		[]byte(p.SessionID),
		taskID[:],
		taskHash[:],
		ticketHash[:],
		workerBytes,
		Uint64(p.ServiceAuthorizationNonce),
		[]byte(p.MediaType),
		outputHash[:],
		Uint64(p.OutputSizeBytes),
		Uint64(p.WorkUnits),
		anchorRoot[:],
		Uint64(p.OpeningSizeBytes),
		FieldFrame(pathParts...),
		Uint64(p.MeasuredAudioDurationMS),
	), nil
}

// EncodeInlineMediaProofHeader serializes an InlineMediaDeliveryProofV1 as base64url JSON.
func EncodeInlineMediaProofHeader(proof InlineMediaDeliveryProofV1) (string, error) {
	if _, err := proof.SigningDigest(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return "", fmt.Errorf("%w: marshal proof: %v", ErrInlineMediaProof, err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeInlineMediaProofHeader decodes and structurally validates an InlineMediaProofHeader.
func DecodeInlineMediaProofHeader(encoded string) (InlineMediaDeliveryProofV1, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return InlineMediaDeliveryProofV1{}, fmt.Errorf("%w: empty proof header", ErrInlineMediaProof)
	}
	if len(trimmed) > 16<<10 {
		return InlineMediaDeliveryProofV1{}, fmt.Errorf("%w: proof header too large (%d bytes)", ErrInlineMediaProof, len(trimmed))
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return InlineMediaDeliveryProofV1{}, fmt.Errorf("%w: base64 decode: %v", ErrInlineMediaProof, err)
	}
	var proof InlineMediaDeliveryProofV1
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&proof); err != nil {
		return InlineMediaDeliveryProofV1{}, fmt.Errorf("%w: json decode: %v", ErrInlineMediaProof, err)
	}
	if _, err := proof.SigningDigest(); err != nil {
		return InlineMediaDeliveryProofV1{}, err
	}
	return proof, nil
}

// StreamingSHA256Verifier wraps an io.Reader, forwarding chunks immediately while
// computing SHA-256 on the fly and verifying exact byte count and SHA-256 digest
// BEFORE returning io.EOF. Any overrun or digest mismatch aborts the stream with
// a typed error rather than completing cleanly.
type StreamingSHA256Verifier struct {
	src          io.Reader
	hasher       hash.Hash
	expectedHash [32]byte
	expectedSize uint64
	maxBytes     uint64
	bytesRead    uint64
	verified     bool
	terminalErr  error
}

// NewStreamingSHA256Verifier constructs an on-the-fly streaming SHA-256 verifier.
func NewStreamingSHA256Verifier(src io.Reader, expectedHash [32]byte, expectedSize, maxBytes uint64) (*StreamingSHA256Verifier, error) {
	if src == nil {
		return nil, errors.New("dispatch: nil inline media reader")
	}
	if expectedSize == 0 {
		return nil, fmt.Errorf("%w: expectedSize must be positive", ErrInlineOutputSizeMismatch)
	}
	if maxBytes > 0 && expectedSize > maxBytes {
		return nil, fmt.Errorf("%w: size %d > max %d", ErrInlineOutputSizeExceeded, expectedSize, maxBytes)
	}
	return &StreamingSHA256Verifier{
		src:          src,
		hasher:       sha256.New(),
		expectedHash: expectedHash,
		expectedSize: expectedSize,
		maxBytes:     maxBytes,
	}, nil
}

// Read forwards bytes from the underlying stream, updates the running SHA-256 state,
// enforces expectedSize/maxBytes bounds immediately, and verifies the final digest on EOF.
func (v *StreamingSHA256Verifier) Read(p []byte) (int, error) {
	if v.terminalErr != nil {
		return 0, v.terminalErr
	}
	if v.verified {
		return 0, io.EOF
	}
	n, err := v.src.Read(p)
	if n > 0 {
		v.bytesRead += uint64(n)
		if v.maxBytes > 0 && v.bytesRead > v.maxBytes {
			v.terminalErr = fmt.Errorf("%w: read %d bytes > limit %d", ErrInlineOutputSizeExceeded, v.bytesRead, v.maxBytes)
			return 0, v.terminalErr
		}
		if v.bytesRead > v.expectedSize {
			v.terminalErr = fmt.Errorf("%w: read %d bytes > expected %d", ErrInlineOutputSizeMismatch, v.bytesRead, v.expectedSize)
			return 0, v.terminalErr
		}
		_, _ = v.hasher.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		if fErr := v.finalize(); fErr != nil {
			v.terminalErr = fErr
			return n, fErr
		}
		return n, io.EOF
	}
	if err != nil {
		v.terminalErr = err
		return n, err
	}
	return n, nil
}

func (v *StreamingSHA256Verifier) finalize() error {
	if v.verified {
		return nil
	}
	if v.bytesRead != v.expectedSize {
		return fmt.Errorf("%w: got %d bytes, expected %d", ErrInlineOutputSizeMismatch, v.bytesRead, v.expectedSize)
	}
	var sum [32]byte
	copy(sum[:], v.hasher.Sum(nil))
	if sum != v.expectedHash {
		return fmt.Errorf("%w: got 0x%x, expected 0x%x", ErrInlineOutputHashMismatch, sum, v.expectedHash)
	}
	v.verified = true
	return nil
}

// BytesRead returns the number of payload bytes read so far.
func (v *StreamingSHA256Verifier) BytesRead() uint64 { return v.bytesRead }

// Verified reports whether the stream reached EOF with matching size and SHA-256 digest.
func (v *StreamingSHA256Verifier) Verified() bool { return v.verified }
