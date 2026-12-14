package dispatch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const tinyByteLevelTokenizer = `{
	"model": {"type": "BPE", "vocab": {"Hello": 1, "Ġworld": 2}},
	"decoder": {"type": "ByteLevel"},
	"added_tokens": [{"id": 0, "content": "<|endoftext|>", "special": true}]
}`

// Round 4 (TOKSPEC 5): only *.spec.json files are loaded; a file that does not parse or whose
// vocabulary cannot be built is skipped and reported, never fatal; a profile without model_id is
// skipped unless explicitly "default": true, and only that explicit flag sets the default spec.
func TestLoadSpecsDirSuffixSkipsAndExplicitDefault(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "qwen.tokenizer.json", tinyByteLevelTokenizer)
	writeTestFile(t, dir, "good.spec.json", `{"model_id": "0xaa", "tokenizer_json_path": "qwen.tokenizer.json",
		"stop_token_ids": [0], "prompt_template_overhead_tokens": 160}`)
	writeTestFile(t, dir, "broken.spec.json", `{"model_id": "0xbb", `)
	writeTestFile(t, dir, "notes.json", `this is not a spec and not JSON`)
	writeTestFile(t, dir, "README.md", "# specs\n")
	writeTestFile(t, dir, "SOURCES.tsv", "spec_file\ttokenizer_file\n")
	writeTestFile(t, dir, "nomodel.spec.json", `{"tokenizer_json_path": "qwen.tokenizer.json"}`)
	writeTestFile(t, dir, "missingtok.spec.json", `{"model_id": "0xcc", "tokenizer_json_path": "absent.tokenizer.json"}`)

	loaded, err := LoadBillingTemplateSpecsFromDir(dir)
	if err != nil {
		t.Fatalf("a bad spec file must not fail the load: %v", err)
	}
	if loaded.Default != nil {
		t.Fatalf("a spec without model_id became the Builder-wide default: %+v", loaded.Default)
	}
	if len(loaded.Profiles) != 1 || loaded.Profiles[0].ModelID != "0xaa" || loaded.Profiles[0].ProfileVersion != 1 ||
		loaded.Profiles[0].Spec.PromptOverheadTokens != 160 {
		t.Fatalf("profiles %+v", loaded.Profiles)
	}
	skipped := map[string]string{}
	for _, s := range loaded.Skipped {
		skipped[filepath.Base(s.Path)] = s.Reason
	}
	if len(skipped) != 3 || !strings.HasPrefix(skipped["broken.spec.json"], "parse:") ||
		!strings.Contains(skipped["nomodel.spec.json"], "no model_id") || !strings.HasPrefix(skipped["missingtok.spec.json"], "build:") {
		t.Fatalf("skipped %+v", loaded.Skipped)
	}

	writeTestFile(t, dir, "fallback.spec.json", `{"default": true, "tokenizer_json_path": "qwen.tokenizer.json"}`)
	loaded, err = LoadBillingTemplateSpecsFromDir(dir)
	if err != nil || loaded.Default == nil || len(loaded.Profiles) != 1 {
		t.Fatalf("explicit default: err=%v default=%v profiles=%d", err, loaded.Default != nil, len(loaded.Profiles))
	}

	if _, err := LoadBillingTemplateSpecsFromDir(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("an unreadable spec_dir must still be reported as an error")
	}
}

// Round 4 (TOKSPEC 3): added tokens listed only in tokenizer_config.json's added_tokens_decoder
// (RedHatAI/Qwen3.5-9B-FP8-dynamic's audio tokens 248070-248076) are loaded, from the file the spec
// names and from the sibling NAME.tokenizer_config.json.
func TestTokenizerConfigAddedTokens(t *testing.T) {
	const cfg = `{"added_tokens_decoder": {
		"0": {"content": "<|endoftext|>", "special": true},
		"5": {"content": "<|audio_start|>", "special": true},
		"6": {"content": "<tts_pad>", "special": true},
		"7": {"content": "<plain_added>", "special": false}
	}, "model_max_length": 262144}`
	check := func(name string, vocab [][]byte, specials map[uint32]bool) {
		t.Helper()
		if len(vocab) != 8 || string(vocab[5]) != "<|audio_start|>" || string(vocab[6]) != "<tts_pad>" || string(vocab[7]) != "<plain_added>" {
			t.Fatalf("%s: config-only added tokens missing: %q", name, vocab)
		}
		if !specials[0] || !specials[5] || !specials[6] || specials[7] {
			t.Fatalf("%s: specials %v", name, specials)
		}
		if string(vocab[2]) != " world" || string(vocab[0]) != "<|endoftext|>" {
			t.Fatalf("%s: tokenizer.json entries changed: %q", name, vocab)
		}
	}

	dir := t.TempDir()
	writeTestFile(t, dir, "q35.tokenizer.json", tinyByteLevelTokenizer)
	if vocab, _, err := LoadHFTokenizerJSON(filepath.Join(dir, "q35.tokenizer.json")); err != nil || len(vocab) != 3 {
		t.Fatalf("without a config: len=%d err=%v", len(vocab), err)
	}

	// The sibling NAME.tokenizer_config.json is picked up automatically.
	writeTestFile(t, dir, "q35.tokenizer_config.json", cfg)
	vocab, specials, err := LoadHFTokenizerJSON(filepath.Join(dir, "q35.tokenizer.json"))
	if err != nil {
		t.Fatal(err)
	}
	check("sibling", vocab, specials)

	// A spec may name the config explicitly.
	dir2 := t.TempDir()
	writeTestFile(t, dir2, "tok.json.txt", tinyByteLevelTokenizer)
	writeTestFile(t, dir2, "hf_config.json.txt", cfg)
	writeTestFile(t, dir2, "q35.spec.json", `{"model_id": "0xdd", "tokenizer_json_path": "tok.json.txt",
		"tokenizer_config_path": "hf_config.json.txt", "stop_token_ids": [0]}`)
	loaded, err := LoadBillingTemplateSpecsFromDir(dir2)
	if err != nil || len(loaded.Profiles) != 1 || len(loaded.Skipped) != 0 {
		t.Fatalf("spec with tokenizer_config_path: %+v %v", loaded, err)
	}
	sp := loaded.Profiles[0].Spec
	check("spec field", sp.VocabRawBytes, sp.SpecialAddedTokens)

	// The audio token is now in the billing vocabulary: an honest output containing it verifies
	// instead of falling to token_id_outside_billing_vocabulary.
	ids := []uint32{1, 2, 5}
	if res := verifyRaw(t, &sp, ids, "Hello world<|audio_start|>"); res.Status != BillingCheckStatusVerified {
		t.Fatalf("output with a config-only special token: %+v", res)
	}

	writeTestFile(t, dir2, "bad.spec.json", `{"model_id": "0xee", "tokenizer_json_path": "tok.json.txt",
		"tokenizer_config_path": "absent_config.json"}`)
	if loaded, err := LoadBillingTemplateSpecsFromDir(dir2); err != nil || len(loaded.Profiles) != 1 || len(loaded.Skipped) != 1 {
		t.Fatalf("a missing named tokenizer_config must skip that profile only: %+v %v", loaded, err)
	}
}

// Round 4 (TOKSPEC 2): on a SentencePiece vocabulary the non-special added tokens decode U+2581 to
// a space like every other piece (Gemma's indentation tokens); special added tokens stay verbatim.
// ByteLevel vocabularies are untouched.
func TestSentencePieceAddedTokensDecodeSpaceMarker(t *testing.T) {
	vocab, specials, err := LoadHFTokenizerJSON("testdata/billing_tokenizers/gemma2_sentencepiece_added.tokenizer.json")
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[uint32]string{139: "  ", 140: "   ", 141: "    ", 145: "        ", 108: "\n"} {
		if !bytes.Equal(vocab[id], []byte(want)) {
			t.Fatalf("gemma added token %d = %q, want %q", id, vocab[id], want)
		}
	}
	if string(vocab[107]) != "<end_of_turn>" || !specials[107] || specials[139] {
		t.Fatalf("special added tokens: [107]=%q specials=%v", vocab[107], specials)
	}

	dir := t.TempDir()
	writeTestFile(t, dir, "bl.tokenizer.json", `{
		"model": {"type": "BPE", "vocab": {"a": 0}},
		"decoder": {"type": "ByteLevel"},
		"added_tokens": [{"id": 1, "content": "▁x", "special": false}]
	}`)
	vocab, _, err = LoadHFTokenizerJSON(filepath.Join(dir, "bl.tokenizer.json"))
	if err != nil || string(vocab[1]) != "▁x" {
		t.Fatalf("ByteLevel added token must stay literal: %q %v", vocab, err)
	}
}
