package dispatch

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestAttestedBillingDigestRules(t *testing.T) {
	var taskID [32]byte
	taskID[0] = 0xAA
	taskID[31] = 0x55
	contentHash := sha256.Sum256([]byte("canonical normalized text"))

	// 1. VERIFIED must yield zero32 and reject non-zero anomaly_class.
	dVerified, err := AttestedBillingDigest(
		BillingCheckStatusVerified,
		BillingAnomalyUnspecified,
		"trueopen-1",
		taskID,
		BillingUnitTextOutputTokens,
		42,
		contentHash,
		DefaultBillingRuleVersion,
	)
	if err != nil {
		t.Fatalf("VERIFIED AttestedBillingDigest failed: %v", err)
	}
	if dVerified != ([32]byte{}) {
		t.Fatalf("expected zero32 for VERIFIED, got %x", dVerified)
	}
	if _, err := AttestedBillingDigest(
		BillingCheckStatusVerified,
		BillingAnomalySuspectedMismatch,
		"trueopen-1",
		taskID,
		BillingUnitTextOutputTokens,
		42,
		contentHash,
		DefaultBillingRuleVersion,
	); !errors.Is(err, ErrBillingAttestation) {
		t.Fatalf("expected ErrBillingAttestation when VERIFIED has non-zero anomaly, got %v", err)
	}

	// 2. PENDING + RULE_UNCOVERED must yield zero32 (miner never accused for uncovered rule).
	dUncovered, err := AttestedBillingDigest(
		BillingCheckStatusPending,
		BillingAnomalyRuleUncovered,
		"trueopen-1",
		taskID,
		BillingUnitTextOutputTokens,
		42,
		contentHash,
		DefaultBillingRuleVersion,
	)
	if err != nil {
		t.Fatalf("RULE_UNCOVERED AttestedBillingDigest failed: %v", err)
	}
	if dUncovered != ([32]byte{}) {
		t.Fatalf("expected zero32 for RULE_UNCOVERED, got %x", dUncovered)
	}

	// 3. PENDING + SUSPECTED_MISMATCH must match exact C6 §2.1 TRUEOPEN_BILLING_ATTEST_V2 preimage.
	dMismatch, err := AttestedBillingDigest(
		BillingCheckStatusPending,
		BillingAnomalySuspectedMismatch,
		"trueopen-1",
		taskID,
		BillingUnitTextOutputTokens,
		42,
		contentHash,
		DefaultBillingRuleVersion,
	)
	if err != nil {
		t.Fatalf("SUSPECTED_MISMATCH AttestedBillingDigest failed: %v", err)
	}
	want := HashFields(
		"TRUEOPEN_BILLING_ATTEST_V2",
		[]byte("trueopen-1"),
		taskID[:],
		Uint32(BillingUnitTextOutputTokens),
		Uint64(42),
		contentHash[:],
		Uint32(1),
	)
	if dMismatch != want || dMismatch == ([32]byte{}) {
		t.Fatalf("SUSPECTED_MISMATCH digest mismatch: got %x, want %x", dMismatch, want)
	}
}

func TestCanonicalTextAccumulatorChunkInvariance(t *testing.T) {
	visible := []byte("Hello, 世界! 🎉 Here is the answer.")
	reasoning := []byte("Step 1: check invariant. Step 2: respond.")
	toolArgs := []byte(`{"city":"Tokyo","unit":"celsius"}`)

	// Stream A: single monolithic chunk.
	accA := NewCanonicalTextAccumulator()
	accA.AppendReasoning(reasoning)
	accA.AppendVisible(visible)
	accA.AppendToolCallDelta(0, "call_abc123", "function", "get_weather", toolArgs)

	// Stream B: 1-byte chunks across every stream channel (simulating arbitrary SSE chunking).
	accB := NewCanonicalTextAccumulator()
	for _, b := range reasoning {
		accB.AppendReasoning([]byte{b})
	}
	for _, b := range visible {
		accB.AppendVisible([]byte{b})
	}
	accB.AppendToolCallDelta(0, "call_", "function", "get_", toolArgs[:10])
	accB.AppendToolCallDelta(0, "abc123", "", "weather", toolArgs[10:])

	if accA.Digest() != accB.Digest() {
		t.Fatalf("chunk boundary changed canonical content digest: %x vs %x", accA.Digest(), accB.Digest())
	}
}

func TestTokenIDsCodecAndOverheadComparison(t *testing.T) {
	ids := []uint32{101, 2048, 99999, 0, 42}
	raw, err := EncodeTokenIDs(ids)
	if err != nil {
		t.Fatalf("EncodeTokenIDs: %v", err)
	}
	if len(raw) != 4+4*len(ids) {
		t.Fatalf("unexpected raw length %d", len(raw))
	}
	decoded, err := DecodeTokenIDs(raw)
	if err != nil {
		t.Fatalf("DecodeTokenIDs: %v", err)
	}
	for i := range ids {
		if decoded[i] != ids[i] {
			t.Fatalf("token[%d] = %d, want %d", i, decoded[i], ids[i])
		}
	}

	hdr, err := EncodeTokenIDsHeader(ids)
	if err != nil {
		t.Fatalf("EncodeTokenIDsHeader: %v", err)
	}
	fromHdr, err := DecodeTokenIDsHeader(hdr)
	if err != nil || len(fromHdr) != len(ids) {
		t.Fatalf("DecodeTokenIDsHeader: %v", err)
	}

	cmp512 := CompareTokenTransportOverhead(512)
	if cmp512.SequenceRawBytes != 2052 || cmp512.HashPlusCountRawBytes != 40 || !cmp512.FitsInlineHeader {
		t.Fatalf("unexpected 512-token comparison: %+v", cmp512)
	}
	cmp16k := CompareTokenTransportOverhead(16384)
	if cmp16k.FitsInlineHeader {
		t.Fatalf("16384 tokens must not fit inline header limit %d", MaxInlineHeaderTokenIDs)
	}
}

func TestVerifyTextTokenBillingBoundaryRules(t *testing.T) {
	// Vocab:
	// 0: <eos> (stop token)
	// 1: "Hello "
	// 2: [0xF0, 0x9F]       (first half of 🎉)
	// 3: [0x8E, 0x89]       (second half of 🎉)
	// 4: " world"
	// 5: "\nUser:"          (stop sequence)
	// 6: [0xE4, 0xB8]       (incomplete 2 bytes of 3-byte CJK '中' 0xE4 0xB8 0xAD)
	// 7: "<think>"
	// 8: "plan"
	// 9: "</think>"
	spec := &BillingTemplateSpecV1{
		VocabRawBytes: [][]byte{
			nil,
			[]byte("Hello "),
			{0xF0, 0x9F},
			{0x8E, 0x89},
			[]byte(" world"),
			[]byte("\nUser:"),
			{0xE4, 0xB8},
			[]byte("<think>"),
			[]byte("plan"),
			[]byte("</think>"),
		},
		StopTokenIDs:      map[uint32]bool{0: true},
		StopSequences:     [][]byte{[]byte("\nUser:")},
		ReasoningOpenTag:  []byte("<think>"),
		ReasoningCloseTag: []byte("</think>"),
	}
	var taskID [32]byte
	taskID[0] = 0x11

	t.Run("Rule1_SplitMultiByteUTF8_And_Rule3_StopToken", func(t *testing.T) {
		ids := []uint32{1, 2, 3, 4, 0} // "Hello 🎉 world" + <eos> => 5 billable tokens!
		commitHash, err := GeneratedTokenIDsHash(ids)
		if err != nil {
			t.Fatal(err)
		}
		res, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 "trueopen-1",
			TaskID:                  taskID,
			ClaimedCompletionTokens: 5,
			GeneratedTokenIDs:       ids,
			ExpectedTokenIDsHash:    &commitHash,
			VisibleUTF8:             []byte("Hello 🎉 world"),
			Spec:                    spec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != BillingCheckStatusVerified || !res.HasVerifiedCompletion || res.VerifiedCompletionTokens != 5 {
			t.Fatalf("expected VERIFIED 5 tokens, got %+v", res)
		}
	})

	t.Run("Rule2_MaxOutputTokens_IncompleteTrailingUTF8", func(t *testing.T) {
		specCap := *spec
		specCap.MaxOutputTokens = 3
		ids := []uint32{1, 4, 6} // "Hello  world" + dangling 0xE4 0xB8 at max_output_tokens=3
		res, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 "trueopen-1",
			TaskID:                  taskID,
			ClaimedCompletionTokens: 3,
			GeneratedTokenIDs:       ids,
			VisibleUTF8:             []byte("Hello  world"), // detokenizer withheld incomplete rune
			Spec:                    &specCap,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != BillingCheckStatusVerified || res.VerifiedCompletionTokens != 3 {
			t.Fatalf("expected Rule 2 dangling UTF-8 to verify 3 tokens, got %+v", res)
		}
	})

	t.Run("Rule3_StopSequenceBilled_And_PostStopGarbageRejected", func(t *testing.T) {
		// Honest stop sequence: token 5 ("\nUser:") triggered stop, stripped from visible stream.
		ids := []uint32{1, 4, 5}
		res, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 "trueopen-1",
			TaskID:                  taskID,
			ClaimedCompletionTokens: 3,
			GeneratedTokenIDs:       ids,
			VisibleUTF8:             []byte("Hello  world"),
			Spec:                    spec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != BillingCheckStatusVerified || res.VerifiedCompletionTokens != 3 {
			t.Fatalf("expected stop-sequence token to verify 3 tokens, got %+v", res)
		}

		// Dishonest inflation: extra tokens padded AFTER EOS token 0.
		inflated := []uint32{1, 4, 0, 4, 4}
		resBad, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 "trueopen-1",
			TaskID:                  taskID,
			ClaimedCompletionTokens: 5,
			GeneratedTokenIDs:       inflated,
			VisibleUTF8:             []byte("Hello  world"),
			Spec:                    spec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resBad.Status != BillingCheckStatusPending || resBad.AnomalyClass != BillingAnomalySuspectedMismatch {
			t.Fatalf("expected post-stop padding to trigger SUSPECTED_MISMATCH, got %+v", resBad)
		}
		if resBad.AttestedBillingUnits != 3 || resBad.AttestedBillingDigest == ([32]byte{}) {
			t.Fatalf("expected attested_units=3 and non-zero digest, got %+v", resBad)
		}
	})

	t.Run("ReasoningStreamAndRuleUncoveredFallback", func(t *testing.T) {
		ids := []uint32{7, 8, 9, 1, 4, 0} // "<think>plan</think>Hello  world<eos>"
		res, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 "trueopen-1",
			TaskID:                  taskID,
			ClaimedCompletionTokens: 6,
			GeneratedTokenIDs:       ids,
			VisibleUTF8:             []byte("Hello  world"),
			ReasoningUTF8:           []byte("plan"),
			Spec:                    spec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Status != BillingCheckStatusVerified || res.VerifiedCompletionTokens != 6 {
			t.Fatalf("expected reasoning+visible stream to verify 6 tokens, got %+v", res)
		}

		// Missing spec -> RULE_UNCOVERED with zero32 digest.
		resUncovered, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 "trueopen-1",
			TaskID:                  taskID,
			ClaimedCompletionTokens: 6,
			GeneratedTokenIDs:       ids,
			VisibleUTF8:             []byte("Hello  world"),
			Spec:                    nil,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resUncovered.Status != BillingCheckStatusPending ||
			resUncovered.AnomalyClass != BillingAnomalyRuleUncovered ||
			resUncovered.AttestedBillingDigest != ([32]byte{}) {
			t.Fatalf("expected RULE_UNCOVERED with zero digest, got %+v", resUncovered)
		}
	})
}

func TestCheckPromptTokensUpperBound(t *testing.T) {
	okRes := CheckPromptTokensUpperBound(45, 120, 64, 8192)
	if !okRes.Verified || okRes.VerifiedPromptTokens != 45 {
		t.Fatalf("expected prompt_tokens=45 <= 184 to verify, got %+v", okRes)
	}

	inflated := CheckPromptTokensUpperBound(500, 120, 64, 8192)
	if inflated.Verified || inflated.AnomalyClass != BillingAnomalySuspectedMismatch {
		t.Fatalf("expected inflated prompt_tokens=500 > 184 to fail, got %+v", inflated)
	}

	zeroOnNonEmpty := CheckPromptTokensUpperBound(0, 120, 64, 8192)
	if zeroOnNonEmpty.Verified || !bytes.Contains([]byte(zeroOnNonEmpty.Reason), []byte("zero_prompt_tokens")) {
		t.Fatalf("expected 0 prompt tokens on non-empty input to fail, got %+v", zeroOnNonEmpty)
	}
}

func TestWorkerBillingMetadataProofRoundTrip(t *testing.T) {
	ids := []uint32{10, 20, 30}
	h, err := GeneratedTokenIDsHash(ids)
	if err != nil {
		t.Fatal(err)
	}
	var hexBuf [66]byte
	copy(hexBuf[:2], "0x")
	const hexChars = "0123456789abcdef"
	for i, b := range h {
		hexBuf[2+2*i] = hexChars[b>>4]
		hexBuf[2+2*i+1] = hexChars[b&0x0F]
	}
	proof := WorkerBillingMetadataProofV1{
		ChainID:                   "trueopen-1",
		SessionID:                 "sess-meta-1",
		TaskID:                    string(hexBuf[:]),
		TaskHash:                  string(hexBuf[:]),
		DispatchTicketHash:        string(hexBuf[:]),
		WorkerOperatorAddress:     testTrueopenAddress(t, 0x31),
		ServiceAuthorizationNonce: 3,
		PromptTokens:              28,
		GeneratedTokenCount:       3,
		GeneratedTokenIDsHash:     string(hexBuf[:]),
		ServiceSignature:          "abcd",
	}
	enc, err := EncodeWorkerBillingMetaHeader(proof)
	if err != nil {
		t.Fatalf("EncodeWorkerBillingMetaHeader: %v", err)
	}
	dec, err := DecodeWorkerBillingMetaHeader(enc)
	if err != nil {
		t.Fatalf("DecodeWorkerBillingMetaHeader: %v", err)
	}
	d1, _ := proof.SigningDigest()
	d2, _ := dec.SigningDigest()
	if d1 != d2 {
		t.Fatalf("WorkerBillingMetadataProofV1 digest mismatch")
	}
}

