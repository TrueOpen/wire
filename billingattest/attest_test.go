package billingattest

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestCanonicalSSEChunkAndTimestampInvariance(t *testing.T) {
	// Stream A: 4 fine-grained SSE chunks with early timestamps and id fields.
	sseA := []byte(
		": keep-alive\n" +
			"data: {\"id\":\"chatcmpl-1\",\"created\":1700000001,\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"先思考\"}}]}\n\n" +
			"data: {\"created\":1700000002,\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"再回答\",\"content\":\"你好，\"}}]}\n\n" +
			"data: {\"id\":\"chatcmpl-1\",\"created\":1700000003,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"世界🌍！\",\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n" +
			"data: {\"id\":\"chatcmpl-1\",\"created\":1700000004,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"Tokyo\\\"}\"}}]}}]}\n\n" +
			"data: [DONE]\n\n",
	)

	// Stream B: 2 coarse chunks with completely different chunk splits, JSON key order, and timestamps.
	sseB := []byte(
		"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"先思考再回答\",\"content\":\"你好，世界\"},\"index\":0}],\"created\":1999999999,\"id\":\"other-id\"}\r\n\r\n" +
			"data: {\"choices\":[{\"delta\":{\"content\":\"🌍！\",\"tool_calls\":[{\"function\":{\"arguments\":\"{\\\"city\\\":\\\"Tokyo\\\"}\",\"name\":\"get_weather\"},\"index\":0}]},\"index\":0}],\"created\":2000000055}\r\n\r\n" +
			"data: [DONE]\r\n\r\n",
	)

	visA, reasA, _, callsA, err := ExtractCanonicalSSEContentV2(sseA)
	if err != nil {
		t.Fatalf("ExtractCanonicalSSEContentV2(A): %v", err)
	}
	visB, reasB, _, callsB, err := ExtractCanonicalSSEContentV2(sseB)
	if err != nil {
		t.Fatalf("ExtractCanonicalSSEContentV2(B): %v", err)
	}

	hashA := CanonicalTextContentHashV2(visA, reasA, callsA)
	hashB := CanonicalTextContentHashV2(visB, reasB, callsB)
	if hashA != hashB {
		t.Fatalf("canonical content SHA-256 differs across SSE chunking/timestamps: %x vs %x", hashA, hashB)
	}

	// Recompute directly from C4 material bundle view (no SSE at all).
	directHash := CanonicalTextContentHashV2(
		[]byte("你好，世界🌍！"),
		[]byte("先思考再回答"),
		[]ToolCallContent{{Name: []byte("get_weather"), RawArgumentsUTF8: []byte(`{"city":"Tokyo"}`)}},
	)
	if hashA != directHash {
		t.Fatalf("SSE-extracted hash %x != direct material bundle hash %x", hashA, directHash)
	}

	var taskID [32]byte
	for i := range taskID {
		taskID[i] = byte(i + 1)
	}
	digestA, err := ComputeBillingAttestDigestV2("trueopen-1", taskID, UnitKindTextOutputTokens, 42, hashA, 1)
	if err != nil {
		t.Fatalf("ComputeBillingAttestDigestV2(A): %v", err)
	}
	digestDirect, err := ComputeBillingAttestDigestV2("trueopen-1", taskID, UnitKindTextOutputTokens, 42, directHash, 1)
	if err != nil {
		t.Fatalf("ComputeBillingAttestDigestV2(direct): %v", err)
	}
	if digestA != digestDirect {
		t.Fatalf("attested_billing_digest mismatch: %x vs %x", digestA, digestDirect)
	}
	t.Logf("golden TRUEOPEN_BILLING_ATTEST_V2 digest = %s (content_sha256 = %s)",
		hex.EncodeToString(digestA[:]), hex.EncodeToString(directHash[:]))
}

func TestStripDanglingTrailingUTF8(t *testing.T) {
	full := []byte("中文🌍") // '中' (3B) + '文' (3B) + '🌍' (4B: F0 9F 8C 8D)
	if clean, stripped := StripDanglingTrailingUTF8(full); stripped != 0 || !bytes.Equal(clean, full) {
		t.Fatalf("valid UTF-8 modified: stripped=%d", stripped)
	}
	for cut := 1; cut <= 3; cut++ {
		truncated := full[:len(full)-cut] // leaves 3, 2, or 1 leading bytes of '🌍'
		wantStrip := 4 - cut
		clean, stripped := StripDanglingTrailingUTF8(truncated)
		if stripped != wantStrip || !bytes.Equal(clean, []byte("中文")) {
			t.Fatalf("cut=%d: got stripped=%d clean=%x, want stripped=%d clean=%x",
				cut, stripped, clean, wantStrip, []byte("中文"))
		}
	}
}

func TestComputeBillingAttestDigestValidation(t *testing.T) {
	var zero, nonZero [32]byte
	nonZero[0] = 0xaa
	if _, err := ComputeBillingAttestDigestV2("", nonZero, UnitKindTextOutputTokens, 10, zero, 1); err == nil {
		t.Fatal("expected error for empty chainID")
	}
	if _, err := ComputeBillingAttestDigestV2("trueopen-1", zero, UnitKindTextOutputTokens, 10, zero, 1); err == nil {
		t.Fatal("expected error for zero taskID")
	}
	if _, err := ComputeBillingAttestDigestV2("trueopen-1", nonZero, UnitKindUnspecified, 10, zero, 1); err == nil {
		t.Fatal("expected error for unspecified unitKind")
	}
}
