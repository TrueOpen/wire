package billingattest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestCrossRepoFixedGoldenVectors(t *testing.T) {
	// Vector 0: TRUEOPEN_GENERATED_TOKEN_IDS_V1 over [2, 257, 65535].
	const wantVec0Hex = "057a76f605b3ba2fa26a92e379b5f0f802d97e379d4efc3a34e287f8e9e05efd"
	v0 := GoldenGeneratedTokenIDsVectorV1()
	if v0.DigestHex != wantVec0Hex {
		t.Fatalf("GoldenGeneratedTokenIDsVectorV1 hex drifted: got %s, want %s", v0.DigestHex, wantVec0Hex)
	}
	gotV0, rawSize, err := GeneratedTokenIDsHashV1([]uint32{2, 257, 65535})
	if err != nil {
		t.Fatalf("GeneratedTokenIDsHashV1: %v", err)
	}
	if rawSize != 16 {
		t.Fatalf("GeneratedTokenIDsHashV1 rawSize = %d, want 16", rawSize)
	}
	if got := hex.EncodeToString(gotV0[:]); got != wantVec0Hex {
		t.Fatalf("Vector 0 mismatch: got %s, want %s", got, wantVec0Hex)
	}

	var taskID [32]byte
	copy(taskID[:], bytes.Repeat([]byte{0x11}, 32))

	// Vector 1: thinking_and_tool_calls (explicitly pinned literal hex strings).
	const (
		wantV1ContentHex = "b4f2819337818fba64d7a9862829186d7114525a9670042565e14cba6e832367"
		wantV1DigestHex  = "f53c4e714dacb5759634fd152f2a1c01b79d2daf0b79cfa97f2561d57414a37a"
	)
	v1Calls := []ToolCallContent{
		{Name: []byte("get_weather"), RawArgumentsUTF8: []byte(`{"city":"Tokyo","unit":"celsius"}`)},
		{Name: []byte("get_time"), RawArgumentsUTF8: []byte(`{"tz":"Asia/Tokyo"}`)},
	}
	v1Content := CanonicalTextContentHashV2(
		[]byte("Here is the weather query."),
		[]byte("User asked for Tokyo weather; call get_weather first."),
		v1Calls,
	)
	if got := hex.EncodeToString(v1Content[:]); got != wantV1ContentHex {
		t.Fatalf("Vector 1 content_sha256: got %s, want %s", got, wantV1ContentHex)
	}
	v1Digest, err := ComputeBillingAttestDigestV2("trueopen-devnet-1", taskID, UnitKindTextOutputTokens, 42, v1Content, 1)
	if err != nil {
		t.Fatalf("Vector 1 ComputeBillingAttestDigestV2: %v", err)
	}
	if got := hex.EncodeToString(v1Digest[:]); got != wantV1DigestHex {
		t.Fatalf("Vector 1 attested_billing_digest: got %s, want %s", got, wantV1DigestHex)
	}

	// Vector 2: thinking_only.
	const (
		wantV2ContentHex = "5dd65911c9c5a7edcdd5ea90b43b2a3546df647a46c74bdc65bda8236a5411ae"
		wantV2DigestHex  = "9d6851e3a4afce040797504da018d2d5956d2dc03c7af4f527432f16ca5652e8"
	)
	v2Content := CanonicalTextContentHashV2([]byte("42"), []byte("6 * 7 = 42"), nil)
	if got := hex.EncodeToString(v2Content[:]); got != wantV2ContentHex {
		t.Fatalf("Vector 2 content_sha256: got %s, want %s", got, wantV2ContentHex)
	}
	v2Digest, err := ComputeBillingAttestDigestV2("trueopen-devnet-1", taskID, UnitKindTextOutputTokens, 9, v2Content, 1)
	if err != nil {
		t.Fatalf("Vector 2 ComputeBillingAttestDigestV2: %v", err)
	}
	if got := hex.EncodeToString(v2Digest[:]); got != wantV2DigestHex {
		t.Fatalf("Vector 2 attested_billing_digest: got %s, want %s", got, wantV2DigestHex)
	}

	// Vector 3: truncation_dangling_utf8_and_ufffd (all 3 visible inputs must yield identical hex).
	const (
		wantV3ContentHex = "077fc51d4f42a171c1eb602bee88c86c3d29d318c3313e0801672aabca3e63d7"
		wantV3DigestHex  = "add0a173a2fc5bdb7aa249090710a3ceca75f871cc831ee0007ee45e80176a1c"
	)
	v3Inputs := [][]byte{
		[]byte("你好"),
		append([]byte("你好"), 0xe4, 0xb8),
		append([]byte("你好"), 0xef, 0xbf, 0xbd),
	}
	for idx, vis := range v3Inputs {
		c := CanonicalTextContentHashV2(vis, []byte(""), nil)
		if got := hex.EncodeToString(c[:]); got != wantV3ContentHex {
			t.Fatalf("Vector 3 variant[%d] content_sha256: got %s, want %s", idx, got, wantV3ContentHex)
		}
		d, err := ComputeBillingAttestDigestV2("trueopen-devnet-1", taskID, UnitKindTextOutputTokens, 3, c, 1)
		if err != nil {
			t.Fatalf("Vector 3 variant[%d] ComputeBillingAttestDigestV2: %v", idx, err)
		}
		if got := hex.EncodeToString(d[:]); got != wantV3DigestHex {
			t.Fatalf("Vector 3 variant[%d] attested_billing_digest: got %s, want %s", idx, got, wantV3DigestHex)
		}
	}

	// Also verify the exported GoldenBillingVectorsV2() table matches the pinned literals.
	suite := GoldenBillingVectorsV2()
	if len(suite) != 3 {
		t.Fatalf("GoldenBillingVectorsV2 len = %d, want 3", len(suite))
	}
	wantContent := []string{wantV1ContentHex, wantV2ContentHex, wantV3ContentHex}
	wantDigest := []string{wantV1DigestHex, wantV2DigestHex, wantV3DigestHex}
	for i, vec := range suite {
		if vec.CanonicalContentSHA256Hex != wantContent[i] || vec.AttestedBillingDigestHex != wantDigest[i] {
			t.Fatalf("GoldenBillingVectorsV2[%d] hex mismatch", i)
		}
		for j, vis := range vec.VisibleVariants {
			c := CanonicalTextContentHashV2(vis, vec.ReasoningUTF8, vec.ToolCalls)
			if got := hex.EncodeToString(c[:]); got != wantContent[i] {
				t.Fatalf("suite[%d] variant[%d] content_sha256: got %s, want %s", i, j, got, wantContent[i])
			}
			d, err := ComputeBillingAttestDigestV2(vec.ChainID, vec.TaskID, vec.UnitKind, vec.AttestedBillingUnits, c, vec.BillingRuleVersion)
			if err != nil {
				t.Fatalf("suite[%d] variant[%d] digest err: %v", i, j, err)
			}
			if got := hex.EncodeToString(d[:]); got != wantDigest[i] {
				t.Fatalf("suite[%d] variant[%d] digest: got %s, want %s", i, j, got, wantDigest[i])
			}
		}
	}
}

func TestVector1SSEChunkToolCallIDAndTimestampInvariance(t *testing.T) {
	const (
		wantV1ContentHex = "b4f2819337818fba64d7a9862829186d7114525a9670042565e14cba6e832367"
		wantV1DigestHex  = "f53c4e714dacb5759634fd152f2a1c01b79d2daf0b79cfa97f2561d57414a37a"
	)
	var taskID [32]byte
	copy(taskID[:], bytes.Repeat([]byte{0x11}, 32))

	// Stream A: fine-grained SSE chunks with random server tool_call IDs, type tags, keep-alives and early timestamps.
	sseA := []byte(
		": keep-alive\n" +
			"id: evt-101\n" +
			"data: {\"id\":\"chatcmpl-rand-a\",\"created\":1700000001,\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"User asked for Tokyo \"}}]}\n\n" +
			"data: {\"created\":1700000002,\"id\":\"chatcmpl-rand-a\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"weather; call get_weather first.\",\"content\":\"Here is \"}}]}\n\n" +
			"data: {\"id\":\"chatcmpl-rand-a\",\"created\":1700000003,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"the weather query.\",\"tool_calls\":[{\"index\":0,\"id\":\"call_server_uuid_001\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\\\"Tokyo\\\",\"}},{\"index\":1,\"id\":\"call_server_uuid_002\",\"type\":\"function\",\"function\":{\"name\":\"get_time\",\"arguments\":\"{\\\"tz\\\":\"}}]}}]}\n\n" +
			"data: {\"id\":\"chatcmpl-rand-a\",\"created\":1700000004,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"unit\\\":\\\"celsius\\\"}\"}},{\"index\":1,\"function\":{\"arguments\":\"\\\"Asia/Tokyo\\\"}\"}}]}}]}\n\n" +
			"data: [DONE]\n\n",
	)

	// Stream B: coarse CRLF SSE chunks with completely different chunk splits, tool_call IDs, JSON key order and timestamps.
	sseB := []byte(
		"data: {\"choices\":[{\"delta\":{\"content\":\"Here is the weather query.\",\"reasoning_content\":\"User asked for Tokyo weather; call get_weather first.\"},\"index\":0}],\"created\":1999999999,\"id\":\"chatcmpl-other-999\"}\r\n\r\n" +
			"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"{\\\"tz\\\":\\\"Asia/Tokyo\\\"}\",\"name\":\"get_time\"},\"id\":\"call_completely_different_B2\",\"index\":1,\"type\":\"function\"},{\"function\":{\"arguments\":\"{\\\"city\\\":\\\"Tokyo\\\",\\\"unit\\\":\\\"celsius\\\"}\",\"name\":\"get_weather\"},\"id\":\"call_completely_different_B1\",\"index\":0,\"type\":\"function\"}]},\"index\":0}],\"created\":2000000055,\"id\":\"chatcmpl-other-999\"}\r\n\r\n" +
			"data: [DONE]\r\n\r\n",
	)

	for name, stream := range map[string][]byte{"fine_sse_A": sseA, "coarse_sse_B": sseB} {
		vis, reas, _, calls, err := ExtractCanonicalSSEContentV2(stream)
		if err != nil {
			t.Fatalf("ExtractCanonicalSSEContentV2(%s): %v", name, err)
		}
		contentHash := CanonicalTextContentHashV2(vis, reas, calls)
		if got := hex.EncodeToString(contentHash[:]); got != wantV1ContentHex {
			t.Fatalf("%s content_sha256 = %s, want %s", name, got, wantV1ContentHex)
		}
		digest, err := ComputeBillingAttestDigestV2("trueopen-devnet-1", taskID, UnitKindTextOutputTokens, 42, contentHash, 1)
		if err != nil {
			t.Fatalf("ComputeBillingAttestDigestV2(%s): %v", name, err)
		}
		if got := hex.EncodeToString(digest[:]); got != wantV1DigestHex {
			t.Fatalf("%s attested_billing_digest = %s, want %s", name, got, wantV1DigestHex)
		}
	}
}

func TestNormalizeCanonicalUTF8TailAndStripDangling(t *testing.T) {
	full := []byte("中文🌍") // '中' (3B) + '文' (3B) + '🌍' (4B: F0 9F 8C 8D)
	if clean, stripped := StripDanglingTrailingUTF8(full); stripped != 0 || !bytes.Equal(clean, full) {
		t.Fatalf("valid UTF-8 modified: stripped=%d", stripped)
	}
	for cut := 1; cut <= 3; cut++ {
		truncated := full[:len(full)-cut]
		wantStrip := 4 - cut
		clean, stripped := StripDanglingTrailingUTF8(truncated)
		if stripped != wantStrip || !bytes.Equal(clean, []byte("中文")) {
			t.Fatalf("cut=%d: got stripped=%d clean=%x, want stripped=%d clean=%x",
				cut, stripped, clean, wantStrip, []byte("中文"))
		}
		norm, normStripped := NormalizeCanonicalUTF8Tail(truncated)
		if normStripped != wantStrip || !bytes.Equal(norm, []byte("中文")) {
			t.Fatalf("NormalizeCanonicalUTF8Tail cut=%d: got stripped=%d clean=%x", cut, normStripped, norm)
		}
	}
	withReplacement := append([]byte("中文"), 0xef, 0xbf, 0xbd)
	norm, stripped := NormalizeCanonicalUTF8Tail(withReplacement)
	if stripped != 3 || !bytes.Equal(norm, []byte("中文")) {
		t.Fatalf("NormalizeCanonicalUTF8Tail(U+FFFD): got stripped=%d clean=%x", stripped, norm)
	}
}

func TestComputeBillingAttestDigestValidation(t *testing.T) {
	var zero, nonZero [32]byte
	nonZero[0] = 0xaa
	if _, err := ComputeBillingAttestDigestV2("", nonZero, UnitKindTextOutputTokens, 10, zero, 1); !errors.Is(err, ErrEmptyChainID) {
		t.Fatalf("expected ErrEmptyChainID, got %v", err)
	}
	if _, err := ComputeBillingAttestDigestV2("trueopen-1", zero, UnitKindTextOutputTokens, 10, zero, 1); !errors.Is(err, ErrZeroTaskID) {
		t.Fatalf("expected ErrZeroTaskID, got %v", err)
	}
	if _, err := ComputeBillingAttestDigestV2("trueopen-1", nonZero, UnitKindUnspecified, 10, zero, 1); !errors.Is(err, ErrInvalidUnitKind) {
		t.Fatalf("expected ErrInvalidUnitKind, got %v", err)
	}
	if _, err := ComputeBillingAttestDigestV2("trueopen-1", nonZero, UnitKindTextOutputTokens, 10, zero, 0); !errors.Is(err, ErrInvalidRuleVersion) {
		t.Fatalf("expected ErrInvalidRuleVersion for billingRuleVersion=0, got %v", err)
	}
}
