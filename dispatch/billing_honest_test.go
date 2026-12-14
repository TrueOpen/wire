package dispatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// byteVocab returns a 256-entry byte-level vocabulary (token i emits byte i) followed by extra
// tokens, so any output can be tokenized byte by byte without a real tokenizer.
func byteVocab(extra ...string) [][]byte {
	v := make([][]byte, 256, 256+len(extra))
	for i := range v {
		v[i] = []byte{byte(i)}
	}
	for _, e := range extra {
		v = append(v, []byte(e))
	}
	return v
}

func byteIDs(s string) []uint32 {
	out := make([]uint32, 0, len(s))
	for i := 0; i < len(s); i++ {
		out = append(out, uint32(s[i]))
	}
	return out
}

const (
	tokEOS    = 256 // "<|endoftext|>", stop token
	tokImEnd  = 257 // "<|im_end|>", special added token not listed as stop
	tokImSep  = 258 // "<|im_sep|>", special added token
	tokSilent = 259 // "" silent control token
)

func honestSpec() *BillingTemplateSpecV1 {
	return &BillingTemplateSpecV1{
		VocabRawBytes:       byteVocab("<|endoftext|>", "<|im_end|>", "<|im_sep|>", ""),
		StopTokenIDs:        map[uint32]bool{tokEOS: true},
		SpecialSilentTokens: map[uint32]bool{tokSilent: true},
		SpecialAddedTokens:  map[uint32]bool{tokEOS: true, tokImEnd: true, tokImSep: true},
		ToolCallParser:      "hermes@1",
		ReasoningOpenTag:    []byte("<think>"),
		ReasoningCloseTag:   []byte("</think>"),
	}
}

func verifyRaw(t *testing.T, spec *BillingTemplateSpecV1, ids []uint32, stream string) TextBillingVerifyResult {
	t.Helper()
	seg, _, _ := ExtractCanonicalTextSegments([]byte(stream), *spec)
	res, err := VerifyTextTokenBilling(TextBillingVerifyInput{
		ChainID:                 GoldenVectorChainID,
		TaskID:                  GoldenVectorTaskID11(),
		ClaimedCompletionTokens: uint64(len(ids)),
		GeneratedTokenIDs:       ids,
		VisibleUTF8:             seg.VisibleUTF8,
		ReasoningUTF8:           seg.ReasoningUTF8,
		ToolCalls:               seg.ToolCalls,
		Spec:                    spec,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Every honest engine rendering Nexus may not reproduce exactly must stay out of SUSPECTED_MISMATCH:
// it is either VERIFIED or RULE_UNCOVERED, never an accusation.
func TestVerifyTextTokenBillingHonestMinerProtection(t *testing.T) {
	spec := honestSpec()
	cases := []struct {
		name   string
		ids    []uint32
		stream string
		want   uint32 // BillingCheckStatus
		class  uint32
	}{
		{"plain_with_eos", append(byteIDs("Hello world"), tokEOS), "Hello world", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"special_rendered", append(append(byteIDs("Hi"), tokImSep), byteIDs(" there")...), "Hi<|im_sep|> there", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"special_skipped", append(append(byteIDs("Hi"), tokImSep), byteIDs(" there")...), "Hi there", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"unlisted_trailing_eos_skipped", append(byteIDs("Done."), tokImEnd), "Done.", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"silent_control_token", append(append(byteIDs("a"), tokSilent), byteIDs("b")...), "ab", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"multibyte_split_across_tokens", byteIDs("你好，世界"), "你好，世界", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"sentencepiece_leading_space", byteIDs(" Hello"), "Hello", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"thinking_block", byteIDs("<think>\n6 * 7 = 42\n</think>\n\n42"), "<think>\n6 * 7 = 42\n</think>\n\n42", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		{"tool_call", byteIDs("Checking.\n<tool_call>\n{\"name\": \"get_time\", \"arguments\": {\"tz\": \"Asia/Tokyo\"}}\n</tool_call>"),
			"Checking.\n<tool_call>\n{\"name\": \"get_time\", \"arguments\": {\"tz\": \"Asia/Tokyo\"}}\n</tool_call>", BillingCheckStatusVerified, BillingAnomalyUnspecified},
		// Nexus-side decoding differences: never accused.
		{"invalid_utf8_replaced_by_ufffd_mid_output", append(append(byteIDs("ab"), 0xe4), byteIDs("cd")...), "ab�cd", BillingCheckStatusPending, BillingAnomalyRuleUncovered},
		{"id_outside_loaded_vocabulary", []uint32{'a', 99_999}, "a", BillingCheckStatusPending, BillingAnomalyRuleUncovered},
		{"tokens_after_stop_token_ignore_eos", append(append(byteIDs("a"), tokEOS), byteIDs("b")...), "ab", BillingCheckStatusPending, BillingAnomalyRuleUncovered},
		{"cleanup_tokenization_spaces", byteIDs("Hello , world ."), "Hello, world.", BillingCheckStatusPending, BillingAnomalyRuleUncovered},
		{"excess_zero_byte_tokens", append(byteIDs("ok"), tokSilent, tokSilent, tokSilent, tokSilent, tokSilent, tokSilent, tokSilent, tokSilent, tokSilent), "ok", BillingCheckStatusPending, BillingAnomalyRuleUncovered},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := verifyRaw(t, spec, tc.ids, tc.stream)
			if res.Status != tc.want || res.AnomalyClass != tc.class {
				t.Fatalf("status=%d class=%d reason=%q, want status=%d class=%d", res.Status, res.AnomalyClass, res.Reason, tc.want, tc.class)
			}
			if res.AnomalyClass != BillingAnomalySuspectedMismatch && res.AttestedBillingDigest != ([32]byte{}) {
				t.Fatalf("a non-accusation must not carry an attested digest: %x", res.AttestedBillingDigest)
			}
		})
	}
}

// A Worker claiming more tokens than it streamed (padding the sequence with tokens whose bytes
// never reached the user) is still SUSPECTED_MISMATCH with a non-zero digest.
func TestVerifyTextTokenBillingInflationStillSuspected(t *testing.T) {
	spec := honestSpec()
	streamed := "The answer is 42."
	padded := byteIDs(streamed + strings.Repeat(" filler", 40))
	res := verifyRaw(t, spec, padded, streamed)
	if res.Status != BillingCheckStatusPending || res.AnomalyClass != BillingAnomalySuspectedMismatch {
		t.Fatalf("padded claim: status=%d class=%d reason=%q", res.Status, res.AnomalyClass, res.Reason)
	}
	if res.AttestedBillingDigest == ([32]byte{}) {
		t.Fatal("suspected mismatch must carry a TRUEOPEN_BILLING_ATTEST_V2 digest")
	}
	if res.AttestedBillingUnits != uint64(len(streamed)) {
		t.Fatalf("attested units %d, want the %d tokens that match the stream", res.AttestedBillingUnits, len(streamed))
	}
}

// Golden vector 3 (truncation): an honest engine cut off at max_output_tokens inside "世" streams
// either nothing, the dangling bytes or U+FFFD for the last rune; all verify and hash to the pinned digest.
func TestVerifyTextTokenBillingTruncationGoldenVector3(t *testing.T) {
	spec := honestSpec()
	ids := byteIDs("你好\xe4\xb8")
	spec.MaxOutputTokens = uint64(len(ids))
	for _, stream := range []string{"你好", "你好\xe4\xb8", "你好�"} {
		res := verifyRaw(t, spec, ids, stream)
		if res.Status != BillingCheckStatusVerified {
			t.Fatalf("stream %q: status=%d reason=%q", stream, res.Status, res.Reason)
		}
		if got := hex.EncodeToString(res.CanonicalContentSHA256[:]); got != GoldenVector3CanonicalContentSHA256Hex {
			t.Fatalf("stream %q: canonical content %s, want golden %s", stream, got, GoldenVector3CanonicalContentSHA256Hex)
		}
	}
}

// Golden vector 2 (thinking only) rendered the way a Qwen3-style engine commits it.
func TestVerifyTextTokenBillingThinkingGoldenVector2(t *testing.T) {
	spec := honestSpec()
	raw := "<think>\n6 * 7 = 42\n</think>\n\n42"
	res := verifyRaw(t, spec, byteIDs(raw), raw)
	if res.Status != BillingCheckStatusVerified {
		t.Fatalf("status=%d reason=%q", res.Status, res.Reason)
	}
	if got := hex.EncodeToString(res.CanonicalContentSHA256[:]); got != GoldenVector2CanonicalContentSHA256Hex {
		t.Fatalf("canonical content %s, want golden %s", got, GoldenVector2CanonicalContentSHA256Hex)
	}
}

func TestAutoDetectSegmentSpecKeepsDeclaredParsers(t *testing.T) {
	raw := []byte("<think>x</think>y<tool_call>{}</tool_call>")
	got := AutoDetectSegmentSpec(raw, BillingTemplateSpecV1{})
	if string(got.ReasoningOpenTag) != "<think>" || got.ToolCallParser != "hermes@1" {
		t.Fatalf("auto-detect: %+v", got)
	}
	declared := AutoDetectSegmentSpec(raw, BillingTemplateSpecV1{ToolCallParser: "qwen3_coder@1", StartsInReasoningBlock: true})
	if declared.ToolCallParser != "qwen3_coder@1" || len(declared.ReasoningOpenTag) != 0 {
		t.Fatalf("declared parsers must win: %+v", declared)
	}
	if AutoDetectSegmentSpec([]byte("<function=f>"), BillingTemplateSpecV1{}).ToolCallParser != "" {
		t.Fatal("no tool markers: no tool parser")
	}
}

// Golden vector 1 (thinking + two tool calls) rendered the way a Qwen3/Hermes engine commits it:
// the Builder's split of the raw output and the token decode both hash to the pinned digest
// (tool-call arguments enter the preimage as their raw JSON bytes, here written compact).
func TestVerifyTextTokenBillingToolCallsGoldenVector1(t *testing.T) {
	spec := honestSpec()
	raw := "<think>\nUser asked for Tokyo weather; call get_weather first.\n</think>\n\nHere is the weather query." +
		"<tool_call>\n{\"name\": \"get_weather\", \"arguments\": {\"city\":\"Tokyo\",\"unit\":\"celsius\"}}\n</tool_call>\n" +
		"<tool_call>\n{\"name\": \"get_time\", \"arguments\": {\"tz\":\"Asia/Tokyo\"}}\n</tool_call>"
	res := verifyRaw(t, spec, append(byteIDs(raw), tokEOS), raw)
	if res.Status != BillingCheckStatusVerified {
		t.Fatalf("status=%d reason=%q", res.Status, res.Reason)
	}
	if got := hex.EncodeToString(res.CanonicalContentSHA256[:]); got != GoldenVector1CanonicalContentSHA256Hex {
		t.Fatalf("canonical content %s, want golden %s", got, GoldenVector1CanonicalContentSHA256Hex)
	}
}

// Round 2 (audit 2): the input upper bound accuses only with a spec, counts each image at the
// patch_tokens its request states (the model ceiling otherwise), and gives up on video/audio.
func TestPromptUpperBoundHonestMultimodalAndSpecless(t *testing.T) {
	base := PromptTokensUpperBoundInput{ReportedPromptTokens: 20_000, HasTemplateSpec: true, HasCanonicalPromptBytes: true, CanonicalPromptBytes: 300}
	if r := CheckPromptTokensUpperBoundWithOptions(base); r.AnomalyClass != BillingAnomalySuspectedMismatch {
		t.Fatalf("text-only 20000 tokens on 300 bytes: %+v", r)
	}
	noSpec := base
	noSpec.HasTemplateSpec = false
	if r := CheckPromptTokensUpperBoundWithOptions(noSpec); r.AnomalyClass != BillingAnomalyRuleUncovered || r.Reason != "missing_billing_template_spec" {
		t.Fatalf("no spec: %+v", r)
	}
	// A 16-megapixel image referenced by CAS: tiny JSON, ~20k patch tokens stated by the gateway.
	bigImage := base
	bigImage.Images = []uint64{20_480}
	if r := CheckPromptTokensUpperBoundWithOptions(bigImage); !r.Verified || r.MultimodalExtraTokens != 20_480 {
		t.Fatalf("stated patch tokens: %+v", r)
	}
	ceiling := base
	ceiling.Images = []uint64{0}
	ceiling.Spec = &BillingTemplateSpecV1{MaxTokensPerImage: 32_768}
	if r := CheckPromptTokensUpperBoundWithOptions(ceiling); !r.Verified {
		t.Fatalf("image without patch_tokens at the model ceiling: %+v", r)
	}
	media := base
	media.UncountedMedia = true
	if r := CheckPromptTokensUpperBoundWithOptions(media); r.AnomalyClass != BillingAnomalyRuleUncovered || r.Reason != "multimodal_media_not_counted" {
		t.Fatalf("video/audio input: %+v", r)
	}
}

// Round 2 (audit 1): a Worker that reported no duration is never accused.
func TestAudioDurationNotReportedIsRuleUncovered(t *testing.T) {
	r, err := CheckAudioDurationBilling(AudioBillingVerifyInput{
		ChainID: GoldenVectorChainID, TaskID: GoldenVectorTaskID11(), MinerReportedMS: 0,
		Scan: AudioScanResult{Recognized: true, DurationMS: 18_000}, ToleranceBps: 200,
	})
	if err != nil || r.Status != BillingCheckStatusPending || r.AnomalyClass != BillingAnomalyRuleUncovered || r.AttestedBillingDigest != ([32]byte{}) {
		t.Fatalf("unreported duration: %+v %v", r, err)
	}
}

// Round 2 (audit 3): real tokenizer.json files, trimmed to the tokens the cases use (decoder,
// pre-tokenizer and added tokens unchanged): Llama 2 SentencePiece with ByteFallback and Qwen2.5
// ByteLevel; round 4 adds Gemma 2 (SentencePiece whose non-special added tokens "▁▁".."▁▁▁▁▁▁▁▁"
// are indentation runs). testdata/billing_tokenizers/*.cases.json holds each text's ids and the Hugging Face
// tokenizers library's own decode (version recorded in the file), i.e. what an honest engine
// streams. Every case must verify; none may be accused.
func TestRealTokenizerHonestDecodes(t *testing.T) {
	for _, name := range []string{"llama_sentencepiece_bytefallback", "qwen25_bytelevel", "gemma2_sentencepiece_added"} {
		vocab, specials, err := LoadHFTokenizerJSON("testdata/billing_tokenizers/" + name + ".tokenizer.json")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, err := os.ReadFile("testdata/billing_tokenizers/" + name + ".cases.json")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Cases []struct {
				Text     string   `json:"text"`
				IDs      []uint32 `json:"ids"`
				HFDecode string   `json:"hf_decode"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Cases) == 0 {
			t.Fatalf("%s cases: %v", name, err)
		}
		spec := &BillingTemplateSpecV1{
			VocabRawBytes: vocab, SpecialAddedTokens: specials,
			ReasoningOpenTag: []byte("<think>"), ReasoningCloseTag: []byte("</think>"),
		}
		for _, c := range doc.Cases {
			var joined []byte
			for _, id := range c.IDs {
				joined = append(joined, vocab[id]...)
			}
			if bytes.Contains(joined, []byte("▁")) {
				t.Fatalf("%s %q: SentencePiece space marker left in decoded bytes %q", name, c.Text, joined)
			}
			res := verifyRaw(t, spec, c.IDs, c.HFDecode)
			if res.Status != BillingCheckStatusVerified {
				t.Fatalf("%s %q: status=%d class=%d reason=%q (decoded %q, hf %q)", name, c.Text, res.Status, res.AnomalyClass, res.Reason, joined, c.HFDecode)
			}
		}
	}
}

// Round 3 (new 3): an image counts max(patch_tokens, ceiling) by default, and a spec may declare
// its model's algorithm. An honest LLaVA small image (patch_tokens 16, real cost 576) and an
// InternVL multi-tile image must not exceed the bound.
func TestImageTokenAllowanceAlgorithms(t *testing.T) {
	llavaDefault := &BillingTemplateSpecV1{MaxTokensPerImage: 576}
	llavaFixed := &BillingTemplateSpecV1{ImageTokenAlgorithm: ImageTokensFixed, ImageFixedTokens: 576}
	internvl := &BillingTemplateSpecV1{ImageTokenAlgorithm: ImageTokensTiles, ImageMaxTiles: 12, ImageTokensPerTile: 256}
	qwen := &BillingTemplateSpecV1{ImageTokenAlgorithm: ImageTokensPatch}
	for _, c := range []struct {
		name   string
		spec   *BillingTemplateSpecV1
		stated uint64
		want   uint64
	}{
		{"no_spec_unstated", nil, 0, DefaultMaxTokensPerImage},
		{"no_spec_big_stated", nil, 20_480, 20_480},
		{"default_small_patch_uses_ceiling", llavaDefault, 16, 576},
		{"default_big_patch_wins", llavaDefault, 900, 900},
		{"fixed", llavaFixed, 16, 576},
		{"tiles", internvl, 16, 3_072},
		{"patch_stated", qwen, 1_234, 1_234},
		{"patch_unstated_falls_back", qwen, 0, DefaultMaxTokensPerImage},
	} {
		if got := ImageTokenAllowance(c.spec, c.stated); got != c.want {
			t.Fatalf("%s: allowance %d, want %d", c.name, got, c.want)
		}
	}
	// LLaVA: 600 prompt tokens on a 20-byte prompt with one small image is honest.
	r := CheckPromptTokensUpperBoundWithOptions(PromptTokensUpperBoundInput{
		ReportedPromptTokens: 600, HasTemplateSpec: true, HasCanonicalPromptBytes: true, CanonicalPromptBytes: 20,
		Images: []uint64{16}, Spec: llavaDefault,
	})
	if !r.Verified {
		t.Fatalf("honest LLaVA small image: %+v", r)
	}
}

// Round 3, second revision: the duration check flags only over-reporting. An honest ASR duration
// taken from the transcript's last segment (shorter than the audio) is VERIFIED at the Worker's
// lower number; a report above scan + tolerance is still a mismatch.
func TestAudioDurationOnlyOverReportIsMismatch(t *testing.T) {
	check := func(reported uint64) AudioBillingVerifyResult {
		t.Helper()
		r, err := CheckAudioDurationBilling(AudioBillingVerifyInput{
			ChainID: GoldenVectorChainID, TaskID: GoldenVectorTaskID11(), MinerReportedMS: reported,
			Scan: AudioScanResult{Recognized: true, DurationMS: 60_000}, ToleranceBps: 200,
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := check(41_000); r.Status != BillingCheckStatusVerified || r.AttestedBillingUnits != 41_000 {
		t.Fatalf("under-report: %+v", r)
	}
	if r := check(61_200); r.Status != BillingCheckStatusVerified {
		t.Fatalf("over by exactly the tolerance: %+v", r)
	}
	if r := check(61_201); r.AnomalyClass != BillingAnomalySuspectedMismatch {
		t.Fatalf("over the tolerance: %+v", r)
	}
}
