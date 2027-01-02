package dispatch

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Domains, methods, and HTTP header for per-request cryptographic user/session-key
// authentication on off-chain inline media download and verified usage queries (Issue 7).
const (
	DomainSDKBodyFetchInlineMediaV1 = "TRUEOPEN_SDK_BODY_FETCH_INLINE_MEDIA_V1"
	DomainSDKBodyGetBillingUsageV1  = "TRUEOPEN_SDK_BODY_GET_BILLING_USAGE_V1"

	MethodFetchInlineMedia = "FetchInlineMedia"
	MethodGetBillingUsage  = "GetBillingUsage"

	// MethodOpenTaskStream and EndpointOpenTaskStream are the method and the
	// endpoint of an SDKRequestEnvelopeV2 that signs IngressAPI.OpenTaskStream.
	// Its body_digest is under DomainSDKBodyOpenTaskV1, the body domain of
	// OpenTask.
	MethodOpenTaskStream    = "OpenTaskStream"
	EndpointOpenTaskStream  = "/nexus.v1.IngressAPI/OpenTaskStream"
	DomainSDKBodyOpenTaskV1 = "TRUEOPEN_SDK_BODY_OPEN_TASK_V1"
	// OpenTaskStreamCapabilityHeader is the HTTP response header in which a
	// Builder declares that it serves IngressAPI.OpenTaskStream and the most
	// input bytes it takes there: a decimal byte count, 1..MaxInlineInputBytes,
	// written and read like InlineInputCapabilityHeader. An absent, malformed,
	// zero or larger value declares nothing. It is transport metadata outside
	// every signature.
	OpenTaskStreamCapabilityHeader = "Trueopen-Open-Task-Stream-Max-Input-Bytes"
	// RecommendedOpenTaskStreamMaxInputBytes (256 KiB) is the recommended
	// deployment value of a Builder's bound; the call is off unless it is set.
	RecommendedOpenTaskStreamMaxInputBytes = 256 << 10

	// RequestAuthHeader carries a base64url-encoded JSON SDKHTTPRequestAuthV1 per-request
	// signature envelope (equivalent to SDKRequestEnvelopeV2) on HTTP GET endpoints.
	RequestAuthHeader = "Trueopen-Request-Auth"
)

// ParseOpenTaskStreamCapability reads an OpenTaskStreamCapabilityHeader value:
// the declared byte count, or 0 when it declares nothing.
func ParseOpenTaskStreamCapability(header string) uint64 {
	return ParseInlineInputCapability(header)
}

// FormatOpenTaskStreamCapability is the OpenTaskStreamCapabilityHeader value
// that declares maxBytes, or "" when maxBytes declares nothing.
func FormatOpenTaskStreamCapability(maxBytes uint64) string {
	return FormatInlineInputCapability(maxBytes)
}

// OpenTaskBodyDigest computes H_FIELDS_V1("TRUEOPEN_SDK_BODY_OPEN_TASK_V1",
// task_hash, session_id, order_sequence, user_address, input_size_bytes,
// input_hash, input_media_type, idempotency_key): the body_digest of an OpenTask
// and of an OpenTaskStream request. userAddress is the 20 address bytes.
func OpenTaskBodyDigest(taskHash, sessionID [32]byte, orderSequence uint64, userAddress [20]byte, inputSizeBytes uint64, inputHash [32]byte, inputMediaType, idempotencyKey string) [32]byte {
	return HashFields(DomainSDKBodyOpenTaskV1, taskHash[:], sessionID[:], Uint64(orderSequence), userAddress[:], Uint64(inputSizeBytes), inputHash[:], []byte(inputMediaType), []byte(idempotencyKey))
}

var ErrRequestAuthHeader = errors.New("dispatch: invalid per-request authentication header")

// SDKHTTPSessionGrantV1 is the JSON wire encoding of nexus.v1.SessionGrantV1 inside SDKHTTPRequestAuthV1.
type SDKHTTPSessionGrantV1 struct {
	ChainID          string `json:"chain_id"`
	User             string `json:"user"`
	SessionKeyHex    string `json:"session_key"`
	ExpiryHeight     uint64 `json:"expiry_height"`
	GrantNonceHex    string `json:"grant_nonce"`
	UserSignatureHex string `json:"user_signature"`
	SignatureChainID uint64 `json:"signature_chain_id"`
}

// SDKHTTPRequestAuthV1 carries a single-use per-request cryptographic signature
// (matching nexus.v1.SDKRequestEnvelopeV2 / EIP-712 "TrueOpen SDK Request" v1)
// for HTTP GET /v1/media/inline/{session_id}/{task_id} and GET /v1/billing/usage/{session_id}/{task_id}.
type SDKHTTPRequestAuthV1 struct {
	RequestDomain      string                 `json:"request_domain"`
	ChainID            string                 `json:"chain_id"`
	Method             string                 `json:"method"`
	Endpoint           string                 `json:"endpoint"`
	SessionID          string                 `json:"session_id"`
	TaskID             string                 `json:"task_id"`
	RequestNonceHex    string                 `json:"request_nonce"`
	ExpiryHeightOrTime int64                  `json:"expiry_height_or_time"`
	BodyDigestHex      string                 `json:"body_digest"`
	SignerAddress      string                 `json:"signer_address"`
	SignatureHex       string                 `json:"signature"`
	SignatureChainID   uint64                 `json:"signature_chain_id"`
	SessionGrant       *SDKHTTPSessionGrantV1 `json:"session_grant,omitempty"`
}

// FormatHexHash32 returns canonical "0x" + 64 lowercase hex characters for a 32-byte digest.
func FormatHexHash32(h [32]byte) string {
	return "0x" + hex.EncodeToString(h[:])
}

// CanonicalHexHash32 validates a 32-byte hex string (with or without 0x) and returns
// its canonical "0x" + 64 lowercase hex representation.
func CanonicalHexHash32(raw string) (string, error) {
	parsed, err := ParseHexHash32(raw)
	if err != nil {
		return "", err
	}
	return FormatHexHash32(parsed), nil
}

// IsCanonicalHexHash32 reports whether raw is strictly "0x" followed by 64 lowercase hex chars.
func IsCanonicalHexHash32(raw string) bool {
	if len(raw) != 66 || raw[0] != '0' || raw[1] != 'x' {
		return false
	}
	for i := 2; i < 66; i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// FetchInlineMediaBodyDigest computes H_FIELDS_V1("TRUEOPEN_SDK_BODY_FETCH_INLINE_MEDIA_V1", session_id_raw32, task_id_raw32).
func FetchInlineMediaBodyDigest(sessionID, taskID [32]byte) [32]byte {
	return HashFields(DomainSDKBodyFetchInlineMediaV1, sessionID[:], taskID[:])
}

// GetBillingUsageBodyDigest computes H_FIELDS_V1("TRUEOPEN_SDK_BODY_GET_BILLING_USAGE_V1", session_id_raw32, task_id_raw32).
func GetBillingUsageBodyDigest(sessionID, taskID [32]byte) [32]byte {
	return HashFields(DomainSDKBodyGetBillingUsageV1, sessionID[:], taskID[:])
}

// EncodeRequestAuthHeader serializes SDKHTTPRequestAuthV1 as base64url JSON.
func EncodeRequestAuthHeader(auth SDKHTTPRequestAuthV1) (string, error) {
	raw, err := json.Marshal(auth)
	if err != nil {
		return "", fmt.Errorf("%w: marshal: %v", ErrRequestAuthHeader, err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeRequestAuthHeader decodes a base64url JSON Trueopen-Request-Auth header.
func DecodeRequestAuthHeader(encoded string) (SDKHTTPRequestAuthV1, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return SDKHTTPRequestAuthV1{}, fmt.Errorf("%w: missing %s header", ErrRequestAuthHeader, RequestAuthHeader)
	}
	if len(trimmed) > 16<<10 {
		return SDKHTTPRequestAuthV1{}, fmt.Errorf("%w: header too large", ErrRequestAuthHeader)
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return SDKHTTPRequestAuthV1{}, fmt.Errorf("%w: base64 decode: %v", ErrRequestAuthHeader, err)
	}
	var out SDKHTTPRequestAuthV1
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return SDKHTTPRequestAuthV1{}, fmt.Errorf("%w: json decode: %v", ErrRequestAuthHeader, err)
	}
	return out, nil
}

// DecodeHexBytesStrict decodes a lowercase or 0x-prefixed hex string of exact byteLen bytes.
func DecodeHexBytesStrict(raw string, byteLen int) ([]byte, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(raw), "0x")
	if len(trimmed) != byteLen*2 {
		return nil, fmt.Errorf("expected %d hex chars, got %d", byteLen*2, len(trimmed))
	}
	out, err := hex.DecodeString(trimmed)
	if err != nil || len(out) != byteLen {
		return nil, fmt.Errorf("invalid hex bytes")
	}
	return out, nil
}
