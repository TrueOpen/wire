package dispatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCrossRepoGoldenVectors(t *testing.T) {
	// Vector 0: GeneratedTokenIDsHash([2, 257, 65535])
	gotVec0, err := GeneratedTokenIDsHash(GoldenVector0TokenIDs())
	if err != nil {
		t.Fatalf("GeneratedTokenIDsHash(Vector 0): %v", err)
	}
	if gotHex := hex.EncodeToString(gotVec0[:]); gotHex != GoldenVector0GeneratedTokenIDsHashHex {
		t.Fatalf("Vector 0 GeneratedTokenIDsHash = %s, want %s", gotHex, GoldenVector0GeneratedTokenIDsHashHex)
	}

	// Vectors 1..3: CanonicalTextContentSHA256 & AttestedBillingDigest (TRUEOPEN_BILLING_ATTEST_V2)
	for _, vec := range CrossRepoBillingGoldenVectors() {
		t.Run(vec.Name, func(t *testing.T) {
			for vi, vis := range vec.VisibleVariants {
				gotContent := CanonicalTextContentSHA256(vis, vec.Reasoning, vec.ToolCalls)
				if gotHex := hex.EncodeToString(gotContent[:]); gotHex != vec.CanonicalContentSHA256Hex {
					t.Fatalf("variant[%d] CanonicalContentSHA256 = %s, want %s", vi, gotHex, vec.CanonicalContentSHA256Hex)
				}
				gotAttest, err := AttestedBillingDigest(
					BillingCheckStatusPending,
					BillingAnomalySuspectedMismatch,
					vec.ChainID,
					vec.TaskID,
					vec.UnitKind,
					vec.AttestedUnits,
					gotContent,
					vec.RuleVersion,
				)
				if err != nil {
					t.Fatalf("variant[%d] AttestedBillingDigest: %v", vi, err)
				}
				if gotHex := hex.EncodeToString(gotAttest[:]); gotHex != vec.AttestedBillingDigestHex {
					t.Fatalf("variant[%d] AttestedBillingDigest = %s, want %s", vi, gotHex, vec.AttestedBillingDigestHex)
				}
			}
		})
	}

	// Vector 1 invariance: varying provider-synthesized tool call ID and Type (and input slice order with explicit Index)
	// MUST produce the exact same Vector 1 CanonicalContentSHA256 and AttestedBillingDigest.
	vec1 := CrossRepoBillingGoldenVectors()[0]
	reorderedWithRandomIDs := []CanonicalToolCall{
		{
			Index:     1,
			ID:        "call_server_random_999999",
			Type:      "function",
			Name:      "get_time",
			Arguments: []byte(`{"tz":"Asia/Tokyo"}`),
		},
		{
			Index:     0,
			ID:        "chatcmpl-tool-uuid-abcdef",
			Type:      "custom_function",
			Name:      "get_weather",
			Arguments: []byte(`{"city":"Tokyo","unit":"celsius"}`),
		},
	}
	gotContentWithIDs := CanonicalTextContentSHA256(vec1.VisibleVariants[0], vec1.Reasoning, reorderedWithRandomIDs)
	if gotHex := hex.EncodeToString(gotContentWithIDs[:]); gotHex != GoldenVector1CanonicalContentSHA256Hex {
		t.Fatalf("varying tool call ID/Type changed CanonicalContentSHA256: got %s, want %s", gotHex, GoldenVector1CanonicalContentSHA256Hex)
	}
}

func TestAttestedBillingDigestRules(t *testing.T) {
	taskID := GoldenVectorTaskID11()
	contentHash, err := ParseHexHash32(GoldenVector2CanonicalContentSHA256Hex)
	if err != nil {
		t.Fatal(err)
	}

	// 1. VERIFIED must yield zero32 and reject non-zero anomaly_class.
	dVerified, err := AttestedBillingDigest(
		BillingCheckStatusVerified,
		BillingAnomalyUnspecified,
		GoldenVectorChainID,
		taskID,
		BillingUnitTextOutputTokens,
		9,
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
		GoldenVectorChainID,
		taskID,
		BillingUnitTextOutputTokens,
		9,
		contentHash,
		DefaultBillingRuleVersion,
	); !errors.Is(err, ErrBillingAttestation) {
		t.Fatalf("expected ErrBillingAttestation when VERIFIED has non-zero anomaly, got %v", err)
	}

	// 2. PENDING + RULE_UNCOVERED must yield zero32 (miner never accused for uncovered rule).
	dUncovered, err := AttestedBillingDigest(
		BillingCheckStatusPending,
		BillingAnomalyRuleUncovered,
		GoldenVectorChainID,
		taskID,
		BillingUnitTextOutputTokens,
		9,
		contentHash,
		DefaultBillingRuleVersion,
	)
	if err != nil {
		t.Fatalf("RULE_UNCOVERED AttestedBillingDigest failed: %v", err)
	}
	if dUncovered != ([32]byte{}) {
		t.Fatalf("expected zero32 for RULE_UNCOVERED, got %x", dUncovered)
	}

	// 3. ruleVersion == 0 MUST be rejected with ErrBillingAttestation.
	if _, err := AttestedBillingDigest(
		BillingCheckStatusPending,
		BillingAnomalySuspectedMismatch,
		GoldenVectorChainID,
		taskID,
		BillingUnitTextOutputTokens,
		9,
		contentHash,
		0,
	); !errors.Is(err, ErrBillingAttestation) {
		t.Fatalf("expected ErrBillingAttestation for billing_rule_version=0, got %v", err)
	}

	// 4. PENDING + SUSPECTED_MISMATCH must equal fixed GoldenVector2AttestedBillingDigestHex (zero self-output assertion).
	dMismatch, err := AttestedBillingDigest(
		BillingCheckStatusPending,
		BillingAnomalySuspectedMismatch,
		GoldenVectorChainID,
		taskID,
		BillingUnitTextOutputTokens,
		9,
		contentHash,
		1,
	)
	if err != nil {
		t.Fatalf("SUSPECTED_MISMATCH AttestedBillingDigest failed: %v", err)
	}
	if gotHex := hex.EncodeToString(dMismatch[:]); gotHex != GoldenVector2AttestedBillingDigestHex {
		t.Fatalf("SUSPECTED_MISMATCH digest = %s, want %s", gotHex, GoldenVector2AttestedBillingDigestHex)
	}
}

func TestCanonicalTextAccumulatorChunkAndIDInvariance(t *testing.T) {
	visible := []byte("Here is the weather query.")
	reasoning := []byte("User asked for Tokyo weather; call get_weather first.")
	args0 := []byte(`{"city":"Tokyo","unit":"celsius"}`)
	args1 := []byte(`{"tz":"Asia/Tokyo"}`)

	// Stream A: single monolithic chunk with random server call IDs.
	accA := NewCanonicalTextAccumulator()
	accA.AppendReasoning(reasoning)
	accA.AppendVisible(visible)
	accA.AppendToolCallDelta(0, "call_abc123", "function", "get_weather", args0)
	accA.AppendToolCallDelta(1, "call_xyz789", "function", "get_time", args1)

	// Stream B: 1-byte chunks with completely different call IDs.
	accB := NewCanonicalTextAccumulator()
	for _, b := range reasoning {
		accB.AppendReasoning([]byte{b})
	}
	for _, b := range visible {
		accB.AppendVisible([]byte{b})
	}
	accB.AppendToolCallDelta(0, "different_", "function", "get_", args0[:10])
	accB.AppendToolCallDelta(0, "id_1", "", "weather", args0[10:])
	accB.AppendToolCallDelta(1, "different_id_2", "function", "get_time", args1)

	if accA.Digest() != accB.Digest() {
		t.Fatalf("chunk boundary or tool ID changed canonical digest: %x vs %x", accA.Digest(), accB.Digest())
	}
	digestA := accA.Digest()
	if gotHex := hex.EncodeToString(digestA[:]); gotHex != GoldenVector1CanonicalContentSHA256Hex {
		t.Fatalf("accumulator digest = %s, want Vector 1 %s", gotHex, GoldenVector1CanonicalContentSHA256Hex)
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

	// Combined V2 WorkerMeta body (token IDs + 3-segment canonical text).
	seg := CanonicalTextSegmentsV1{
		VisibleUTF8:   []byte("42"),
		ReasoningUTF8: []byte("6 * 7 = 42"),
		ToolCalls: []CanonicalToolCall{
			{Name: "calc", Arguments: []byte(`{"expr":"6*7"}`)},
		},
	}
	v2Body, err := EncodeWorkerBillingMetaBody(ids, &seg)
	if err != nil {
		t.Fatalf("EncodeWorkerBillingMetaBody: %v", err)
	}
	decIDs, decSeg, err := DecodeWorkerBillingMetaBody(v2Body)
	if err != nil || decSeg == nil || len(decIDs) != len(ids) || len(decSeg.ToolCalls) != 1 || decSeg.ToolCalls[0].Name != "calc" {
		t.Fatalf("DecodeWorkerBillingMetaBody failed: ids=%v seg=%+v err=%v", decIDs, decSeg, err)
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

func TestVerifyTextTokenBillingBoundaryAndTemplateRules(t *testing.T) {
	spec := &BillingTemplateSpecV1{
		VocabRawBytes: [][]byte{
			nil,                                                             // 0: <eos>
			[]byte("Hello "),                                                // 1
			{0xF0, 0x9F},                                                    // 2: first half of 🎉
			{0x8E, 0x89},                                                    // 3: second half of 🎉
			[]byte(" world"),                                                // 4
			[]byte("\nUser:"),                                               // 5: stop sequence
			{0xE4, 0xB8},                                                    // 6: incomplete 2 bytes of 3-byte CJK
			[]byte("<think>"),                                               // 7
			[]byte("6 * 7 = 42"),                                            // 8
			[]byte("</think>"),                                              // 9
			[]byte("\n\n"),                                                  // 10
			[]byte("42"),                                                    // 11
			[]byte("Here is the weather query.\n"),                          // 12
			[]byte("<tool_call>\n"),                                         // 13
			[]byte(`{"name":"get_weather","arguments":{"city":"Tokyo"}}`),   // 14
			[]byte("\n</tool_call>"),                                        // 15
			[]byte("<function=get_time>\n<parameter=tz>\nAsia/Tokyo\n</parameter>\n</function>"), // 16
		},
		StopTokenIDs:      map[uint32]bool{0: true},
		StopSequences:     [][]byte{[]byte("\nUser:")},
		ReasoningOpenTag:  []byte("<think>"),
		ReasoningCloseTag: []byte("</think>"),
	}
	taskID := GoldenVectorTaskID11()

	t.Run("Rule1_SplitMultiByteUTF8_And_Rule3_StopToken", func(t *testing.T) {
		ids := []uint32{1, 2, 3, 4, 0}
		commitHash, err := GeneratedTokenIDsHash(ids)
		if err != nil {
			t.Fatal(err)
		}
		res, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 GoldenVectorChainID,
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

	t.Run("Rule2_MaxOutputTokens_DanglingUTF8_And_UFFFD", func(t *testing.T) {
		specCap := *spec
		specCap.MaxOutputTokens = 3
		ids := []uint32{1, 4, 6}
		for _, streamed := range [][]byte{
			[]byte("Hello  world"),
			append([]byte("Hello  world"), 0xef, 0xbf, 0xbd),
			append([]byte("Hello  world"), 0xe4, 0xb8),
		} {
			res, err := VerifyTextTokenBilling(TextBillingVerifyInput{
				ChainID:                 GoldenVectorChainID,
				TaskID:                  taskID,
				ClaimedCompletionTokens: 3,
				GeneratedTokenIDs:       ids,
				VisibleUTF8:             streamed,
				Spec:                    &specCap,
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != BillingCheckStatusVerified || res.VerifiedCompletionTokens != 3 {
				t.Fatalf("expected Rule 2 truncation stream %x to verify 3 tokens, got %+v", streamed, res)
			}
		}
	})

	t.Run("StartsInReasoningBlock_PreInsertedThink_And_UncoveredDegradation", func(t *testing.T) {
		// Qwen3.5 style: prompt ends with "<think>\n", so generated tokens are:
		// [8 ("6 * 7 = 42"), 9 ("</think>"), 10 ("\n\n"), 11 ("42"), 0 (<eos>)] (NO leading <think> token!)
		ids := []uint32{8, 9, 10, 11, 0}

		// 1. When StartsInReasoningBlock is NOT configured on spec, must degrade safely to RULE_UNCOVERED (never SUSPECTED_MISMATCH!).
		resUncovered, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 GoldenVectorChainID,
			TaskID:                  taskID,
			ClaimedCompletionTokens: 5,
			GeneratedTokenIDs:       ids,
			VisibleUTF8:             []byte("42"),
			ReasoningUTF8:           []byte("6 * 7 = 42"),
			Spec:                    spec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resUncovered.Status != BillingCheckStatusPending || resUncovered.AnomalyClass != BillingAnomalyRuleUncovered {
			t.Fatalf("expected pre-inserted <think> without StartsInReasoningBlock to return RULE_UNCOVERED, got %+v", resUncovered)
		}

		// 2. When StartsInReasoningBlock is true, verifies cleanly!
		qwenSpec := *spec
		qwenSpec.StartsInReasoningBlock = true
		resOK, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 GoldenVectorChainID,
			TaskID:                  taskID,
			ClaimedCompletionTokens: 5,
			GeneratedTokenIDs:       ids,
			VisibleUTF8:             []byte("42"),
			ReasoningUTF8:           []byte("6 * 7 = 42"),
			Spec:                    &qwenSpec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resOK.Status != BillingCheckStatusVerified || resOK.VerifiedCompletionTokens != 5 {
			t.Fatalf("expected StartsInReasoningBlock to VERIFY 5 tokens, got %+v", resOK)
		}
		if gotHex := hex.EncodeToString(resOK.CanonicalContentSHA256[:]); gotHex != GoldenVector2CanonicalContentSHA256Hex {
			t.Fatalf("CanonicalContentSHA256 = %s, want Vector 2 %s", gotHex, GoldenVector2CanonicalContentSHA256Hex)
		}
	})

	t.Run("DeterministicToolCallGrammar_Hermes_And_Qwen3XML_And_RuleUncoveredFallback", func(t *testing.T) {
		// Hermes tool-call tokens: <think>6 * 7 = 42</think>\n\nHere is the weather query.\n<tool_call>\n{"name":"get_weather","arguments":{"city":"Tokyo"}}\n</tool_call><eos>
		hermesIDs := []uint32{7, 8, 9, 10, 12, 13, 14, 15, 0}
		toolCalls := []CanonicalToolCall{
			{Index: 0, ID: "call_random_1", Type: "function", Name: "get_weather", Arguments: []byte(`{"city":"Tokyo"}`)},
		}

		// Without ToolCallParser configured -> safe RULE_UNCOVERED fallback.
		resUncov, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 GoldenVectorChainID,
			TaskID:                  taskID,
			ClaimedCompletionTokens: uint64(len(hermesIDs)),
			GeneratedTokenIDs:       hermesIDs,
			VisibleUTF8:             []byte("Here is the weather query."),
			ReasoningUTF8:           []byte("6 * 7 = 42"),
			ToolCalls:               toolCalls,
			Spec:                    spec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resUncov.Status != BillingCheckStatusPending || resUncov.AnomalyClass != BillingAnomalyRuleUncovered {
			t.Fatalf("expected tool calls without ToolCallParser to degrade to RULE_UNCOVERED, got %+v", resUncov)
		}

		// With ToolCallParser = "hermes@1" and ReasoningParser = "qwen3@1" -> VERIFIED!
		hermesSpec := *spec
		hermesSpec.ReasoningParser = "qwen3@1"
		hermesSpec.ToolCallParser = "hermes@1"
		resHermes, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 GoldenVectorChainID,
			TaskID:                  taskID,
			ClaimedCompletionTokens: uint64(len(hermesIDs)),
			GeneratedTokenIDs:       hermesIDs,
			VisibleUTF8:             []byte("Here is the weather query."),
			ReasoningUTF8:           []byte("6 * 7 = 42"),
			ToolCalls:               toolCalls,
			Spec:                    &hermesSpec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resHermes.Status != BillingCheckStatusVerified || resHermes.VerifiedCompletionTokens != uint64(len(hermesIDs)) {
			t.Fatalf("expected hermes@1 tool call tokens to VERIFY, got %+v", resHermes)
		}

		// With ToolCallParser = "qwen3_coder@1" -> VERIFIED!
		xmlIDs := []uint32{8, 9, 10, 13, 16, 15, 0}
		xmlSpec := *spec
		xmlSpec.StartsInReasoningBlock = true
		xmlSpec.ToolCallParser = "qwen3_coder@1"
		resXML, err := VerifyTextTokenBilling(TextBillingVerifyInput{
			ChainID:                 GoldenVectorChainID,
			TaskID:                  taskID,
			ClaimedCompletionTokens: uint64(len(xmlIDs)),
			GeneratedTokenIDs:       xmlIDs,
			VisibleUTF8:             nil,
			ReasoningUTF8:           []byte("6 * 7 = 42"),
			ToolCalls: []CanonicalToolCall{
				{Index: 0, ID: "call_xml_99", Type: "function", Name: "get_time", Arguments: []byte(`{"tz":"Asia/Tokyo"}`)},
			},
			Spec: &xmlSpec,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resXML.Status != BillingCheckStatusVerified || resXML.VerifiedCompletionTokens != uint64(len(xmlIDs)) {
			t.Fatalf("expected qwen3_coder@1 XML tool call tokens to VERIFY, got %+v", resXML)
		}
	})
}

func TestCheckPromptTokensUpperBoundMissingBytesAndMultimodalVLM(t *testing.T) {
	// 1. Missing input byte observation (e.g. after Nexus restart) MUST classify as RULE_UNCOVERED, NEVER SUSPECTED_MISMATCH!
	missing := CheckPromptTokensUpperBoundWithOptions(PromptTokensUpperBoundInput{
		HasTemplateSpec:         true,
		ReportedPromptTokens:    320,
		HasCanonicalPromptBytes: false,
	})
	if missing.Verified || missing.Status != BillingCheckStatusPending || missing.AnomalyClass != BillingAnomalyRuleUncovered {
		t.Fatalf("missing input bytes must yield PENDING + RULE_UNCOVERED, got %+v", missing)
	}

	// 2. VLM multimodal request with 2 referenced images (short 80-byte JSON prompt, 3,200 prompt tokens from vision patches).
	withoutVLM := CheckPromptTokensUpperBound(3200, 80, 64, 32768)
	if withoutVLM.Verified || withoutVLM.AnomalyClass != BillingAnomalySuspectedMismatch {
		t.Fatalf("expected plain text bound 144 to reject 3200 tokens, got %+v", withoutVLM)
	}
	withVLM := CheckPromptTokensUpperBoundWithOptions(PromptTokensUpperBoundInput{
		ReportedPromptTokens:    3200,
		HasTemplateSpec:         true,
		HasCanonicalPromptBytes: true,
		CanonicalPromptBytes:    80,
		TemplateOverheadTokens:  64,
		ImageCount:              2,
		MaxTokensPerImage:       2048,
		MaxContextTokens:        32768,
	})
	if !withVLM.Verified || withVLM.VerifiedPromptTokens != 3200 || withVLM.MultimodalExtraTokens != 4096 || withVLM.UpperBound != 80+64+4096 {
		t.Fatalf("expected VLM multimodal upper bound 4240 to VERIFY 3200 prompt tokens, got %+v", withVLM)
	}
}

func TestLoadBillingTemplateSpecsFromDirAndHFTokenizer(t *testing.T) {
	dir := t.TempDir()
	tokJSON := `{
		"model": {
			"type": "BPE",
			"vocab": {
				"Hello": 1,
				"Ġworld": 2
			}
		},
		"decoder": {"type": "ByteLevel"},
		"added_tokens": [
			{"id": 0, "content": "<|endoftext|>", "special": true},
			{"id": 3, "content": "<think>", "special": true},
			{"id": 4, "content": "</think>", "special": true}
		]
	}`
	if err := os.WriteFile(filepath.Join(dir, "tokenizer.json"), []byte(tokJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	specJSON := `{
		"model_id": "0x82abb29ab60206d5d5296f7f91b06676b8bfdab874d3bef364f800ab40ec67a9",
		"profile_version": 1,
		"default": true,
		"tokenizer_json_path": "tokenizer.json",
		"stop_token_ids": [0],
		"starts_in_reasoning_block": true,
		"reasoning_parser": "qwen3@1",
		"tool_call_parser": "hermes@1",
		"max_tokens_per_image": 3072,
		"rule_version": 1
	}`
	if err := os.WriteFile(filepath.Join(dir, "qwen3.billing_template_spec.v1.json"), []byte(specJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBillingTemplateSpecsFromDir(dir)
	if err != nil {
		t.Fatalf("LoadBillingTemplateSpecsFromDir: %v", err)
	}
	if len(loaded.Profiles) != 1 || loaded.Default == nil {
		t.Fatalf("expected 1 profile + default spec, got %+v", loaded)
	}
	sp := loaded.Profiles[0].Spec
	if !bytes.Equal(sp.VocabRawBytes[1], []byte("Hello")) || !bytes.Equal(sp.VocabRawBytes[2], []byte(" world")) {
		t.Fatalf("ByteLevel BPE GPT-2 space decoding failed: [1]=%q [2]=%q", sp.VocabRawBytes[1], sp.VocabRawBytes[2])
	}
	if !sp.StartsInReasoningBlock || sp.ToolCallParser != "hermes@1" || sp.MaxTokensPerImage != 3072 {
		t.Fatalf("unexpected loaded spec fields: %+v", sp)
	}
}

func TestD5DomainsRegisteredInRegistryJSON(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "registry", "v1", "domains.json"))
	if err != nil {
		t.Fatalf("read registry/v1/domains.json: %v", err)
	}
	var reg struct {
		Domains []struct {
			Domain string `json:"domain"`
			Note   string `json:"note"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatalf("decode domains.json: %v", err)
	}
	byName := make(map[string]string, len(reg.Domains))
	for _, d := range reg.Domains {
		byName[d.Domain] = d.Note
	}
	for _, want := range []string{
		DomainBillingAttestV2,
		DomainWorkerBillingMetaV1,
		DomainInlineMediaDeliveryV1,
		DomainSDKBodyFetchInlineMediaV1,
		DomainSDKBodyGetBillingUsageV1,
	} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("domain %q is not registered in registry/v1/domains.json", want)
		}
	}
	attestNote := byName[DomainBillingAttestV2]
	if !strings.Contains(attestNote, "> 0") || !strings.Contains(attestNote, "milliseconds") {
		t.Fatalf("TRUEOPEN_BILLING_ATTEST_V2 note must document billing_rule_version > 0 and audio milliseconds: %q", attestNote)
	}
}

func TestWorkerBillingMetadataProofRoundTrip(t *testing.T) {
	hHex := "0x" + GoldenVector0GeneratedTokenIDsHashHex
	sessHex := "0x" + strings.Repeat("ab", 32)
	proof := WorkerBillingMetadataProofV1{
		ChainID:                   GoldenVectorChainID,
		SessionID:                 sessHex,
		TaskID:                    hHex,
		TaskHash:                  hHex,
		DispatchTicketHash:        hHex,
		WorkerOperatorAddress:     testTrueopenAddress(t, 0x31),
		ServiceAuthorizationNonce: 3,
		PromptTokens:              28,
		GeneratedTokenCount:       3,
		GeneratedTokenIDsHash:     hHex,
		MeasuredAudioDurationMS:   12500,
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
	if d1 != d2 || dec.SessionID != sessHex || dec.MeasuredAudioDurationMS != 12500 {
		t.Fatalf("WorkerBillingMetadataProofV1 round-trip mismatch")
	}
}
