package dispatch

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

const round5Config = `{"added_tokens_decoder": {"5": {"content": "<|audio_start|>", "special": true}}}`

// D5 round 5 (new 5): a profile that pins tokenizer_sha256 loads only a tokenizer.json whose bytes
// hash to it. A file with another hash, or no file at all, skips the profile (listed in Skipped);
// the other profiles still load.
func TestPinnedTokenizerSHA256MismatchOrMissingSkips(t *testing.T) {
	dir := t.TempDir()
	good := sha256Hex(tinyByteLevelTokenizer)
	writeTestFile(t, dir, "m.tokenizer.json", tinyByteLevelTokenizer)
	// Same vocabulary file, one byte different: a stale or swapped copy.
	writeTestFile(t, dir, "stale.tokenizer.json", tinyByteLevelTokenizer+"\n")
	writeTestFile(t, dir, "ok.spec.json", `{"model_id": "0xa1", "tokenizer_json_path": "m.tokenizer.json",
		"tokenizer_sha256": "`+good+`", "stop_token_ids": [0]}`)
	writeTestFile(t, dir, "prefixed.spec.json", `{"model_id": "0xa2", "tokenizer_json_path": "m.tokenizer.json",
		"tokenizer_sha256": "sha256:`+strings.ToUpper(good)+`"}`)
	writeTestFile(t, dir, "mismatch.spec.json", `{"model_id": "0xb1", "tokenizer_json_path": "stale.tokenizer.json",
		"tokenizer_sha256": "`+good+`"}`)
	writeTestFile(t, dir, "missing.spec.json", `{"model_id": "0xb2", "tokenizer_json_path": "absent.tokenizer.json",
		"tokenizer_sha256": "`+good+`"}`)
	writeTestFile(t, dir, "badhash.spec.json", `{"model_id": "0xb3", "tokenizer_json_path": "m.tokenizer.json",
		"tokenizer_sha256": "abc"}`)
	writeTestFile(t, dir, "cfgonly.spec.json", `{"model_id": "0xb4", "tokenizer_json_path": "m.tokenizer.json",
		"tokenizer_config_sha256": "`+good+`"}`)

	loaded, err := LoadBillingTemplateSpecsFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range loaded.Profiles {
		got[p.ModelID] = true
		if len(p.Spec.VocabRawBytes) != 3 || string(p.Spec.VocabRawBytes[2]) != " world" {
			t.Fatalf("%s vocab %q", p.ModelID, p.Spec.VocabRawBytes)
		}
	}
	if len(got) != 2 || !got["0xa1"] || !got["0xa2"] {
		t.Fatalf("loaded profiles %v, want 0xa1 and 0xa2", got)
	}
	reasons := map[string]string{}
	for _, s := range loaded.Skipped {
		reasons[s.ModelID] = s.Reason
	}
	if len(reasons) != 4 ||
		!strings.Contains(reasons["0xb1"], "sha256 mismatch") || !strings.Contains(reasons["0xb1"], sha256Hex(tinyByteLevelTokenizer+"\n")) ||
		!strings.Contains(reasons["0xb2"], "missing") ||
		!strings.Contains(reasons["0xb3"], "64 hex") ||
		!strings.Contains(reasons["0xb4"], "tokenizer_sha256 is not") {
		t.Fatalf("skipped %+v", loaded.Skipped)
	}
}

// D5 round 5 (new 5): a pinned tokenizer not in the spec directory is found in a Hugging Face hub
// cache snapshot of hf_repo@hf_revision; a stale copy in the spec directory is passed over for a
// snapshot copy that verifies; the tokenizer_config.json is pinned the same way; and a pinned
// profile never picks up an unpinned sibling tokenizer_config.json.
func TestPinnedTokenizerFromHFHubCache(t *testing.T) {
	const repo, rev = "Org/Model-1.5B", "0123456789abcdef0123456789abcdef01234567"
	hub := t.TempDir()
	snap := filepath.Join(hub, "models--Org--Model-1.5B", "snapshots", rev)
	if err := os.MkdirAll(snap, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, snap, "tokenizer.json", tinyByteLevelTokenizer)
	writeTestFile(t, snap, "tokenizer_config.json", round5Config)
	if want := filepath.Join(hub, "models--Org--Model-1.5B", "snapshots", rev, "tokenizer.json"); HFHubSnapshotPath(hub, repo, rev, "tokenizer.json") != want {
		t.Fatalf("snapshot path %q", HFHubSnapshotPath(hub, repo, rev, "tokenizer.json"))
	}
	for _, bad := range [][2]string{{"../x", rev}, {"Org/../x", rev}, {repo, "main"}, {repo, strings.ToUpper(rev)}, {"noslash", rev}} {
		if p := HFHubSnapshotPath(hub, bad[0], bad[1], "tokenizer.json"); p != "" {
			t.Fatalf("%q@%q names a snapshot: %q", bad[0], bad[1], p)
		}
	}

	dir := t.TempDir()
	tokSHA, cfgSHA := sha256Hex(tinyByteLevelTokenizer), sha256Hex(round5Config)
	pinned := `"tokenizer_sha256": "` + tokSHA + `", "hf_repo": "` + repo + `", "hf_revision": "` + rev + `"`
	// Not in the spec directory at all.
	writeTestFile(t, dir, "hub.spec.json", `{"model_id": "0xc1", "tokenizer_json_path": "m.tokenizer.json", `+pinned+`}`)
	// A stale copy in the spec directory.
	writeTestFile(t, dir, "stale.tokenizer.json", tinyByteLevelTokenizer+" ")
	writeTestFile(t, dir, "stale.spec.json", `{"model_id": "0xc2", "tokenizer_json_path": "stale.tokenizer.json", `+pinned+`}`)
	// The pinned tokenizer_config.json from the snapshot (no local path).
	writeTestFile(t, dir, "cfg.spec.json", `{"model_id": "0xc3", `+pinned+`, "tokenizer_config_sha256": "`+cfgSHA+`"}`)
	// A sibling config next to a pinned local tokenizer is not loaded.
	writeTestFile(t, dir, "local.tokenizer.json", tinyByteLevelTokenizer)
	writeTestFile(t, dir, "local.tokenizer_config.json", round5Config)
	writeTestFile(t, dir, "sibling.spec.json", `{"model_id": "0xc4", "tokenizer_json_path": "local.tokenizer.json", "tokenizer_sha256": "`+tokSHA+`"}`)
	// A named config without its sha256 is refused for a pinned profile.
	writeTestFile(t, dir, "cfgnosha.spec.json", `{"model_id": "0xc5", "tokenizer_json_path": "local.tokenizer.json", "tokenizer_sha256": "`+tokSHA+`",
		"tokenizer_config_path": "local.tokenizer_config.json"}`)

	without, err := LoadBillingTemplateSpecsFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(without.Profiles) != 1 || without.Profiles[0].ModelID != "0xc4" || len(without.Skipped) != 4 {
		t.Fatalf("without a hub cache only the local pinned profile loads: profiles %+v skipped %+v", without.Profiles, without.Skipped)
	}

	loaded, err := LoadBillingTemplateSpecsFromDirWithOptions(dir, BillingSpecLoadOptions{HFHubCacheDirs: []string{filepath.Join(hub, "absent"), hub}})
	if err != nil {
		t.Fatal(err)
	}
	specs := map[string]BillingTemplateSpecV1{}
	for _, p := range loaded.Profiles {
		specs[p.ModelID] = p.Spec
	}
	if len(specs) != 4 || len(loaded.Skipped) != 1 || loaded.Skipped[0].ModelID != "0xc5" ||
		!strings.Contains(loaded.Skipped[0].Reason, "no tokenizer_config_sha256") {
		t.Fatalf("with the hub cache: profiles %d skipped %+v", len(specs), loaded.Skipped)
	}
	for _, id := range []string{"0xc1", "0xc2", "0xc4"} {
		if sp := specs[id]; len(sp.VocabRawBytes) != 3 || sp.SpecialAddedTokens[5] {
			t.Fatalf("%s: vocab %q specials %v (no tokenizer_config.json may be loaded)", id, sp.VocabRawBytes, sp.SpecialAddedTokens)
		}
	}
	if sp := specs["0xc3"]; len(sp.VocabRawBytes) != 6 || string(sp.VocabRawBytes[5]) != "<|audio_start|>" || !sp.SpecialAddedTokens[5] {
		t.Fatalf("0xc3: pinned tokenizer_config.json not applied: %q %v", sp.VocabRawBytes, sp.SpecialAddedTokens)
	}

	// The snapshot copy itself goes stale: every profile that relies on it is skipped.
	writeTestFile(t, snap, "tokenizer.json", tinyByteLevelTokenizer+"\n\n")
	loaded, err = LoadBillingTemplateSpecsFromDirWithOptions(dir, BillingSpecLoadOptions{HFHubCacheDirs: []string{hub}})
	if err != nil || len(loaded.Profiles) != 1 || loaded.Profiles[0].ModelID != "0xc4" || len(loaded.Skipped) != 4 {
		t.Fatalf("stale snapshot: profiles %+v skipped %+v err %v", loaded.Profiles, loaded.Skipped, err)
	}
}
