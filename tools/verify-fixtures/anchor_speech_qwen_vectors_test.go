package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// The Qwen3-TTS text forms of docs/ANCHOR_SPEECH_GENERATION_V1.md (sections
// 2 to 4), recomputed here independently of the generator: model ids, input
// hashes, the weighted length, and that every request carries exactly the
// input's members plus model, max_units and request_id.

func speechQwenFixture(t *testing.T) map[string]any {
	t.Helper()
	return loadIntegratedFixture(t, "task", "anchor_speech_qwen3tts_v1.json")
}

func qwenUnitWeight(r rune) int64 {
	in := func(lo, hi rune) bool { return r >= lo && r <= hi }
	switch {
	case in('0', '9'), in(0xFF10, 0xFF19), in(0x3400, 0x4DBF), in(0x4E00, 0x9FFF), in(0xF900, 0xFAFF), in(0x20000, 0x3FFFF):
		return 3
	case in(0x3040, 0x30FF), in(0x31F0, 0x31FF), in(0xFF66, 0xFF9F), in(0xAC00, 0xD7AF), in(0x1100, 0x11FF), in(0x3130, 0x318F):
		return 2
	}
	return 1
}

func qwenUnits(text string) int64 {
	var n int64
	for _, r := range text {
		n += qwenUnitWeight(r)
	}
	return n
}

func TestAnchorSpeechQwenRegistry(t *testing.T) {
	doc := speechQwenFixture(t)
	file := doc["registry_file_utf8"].(string)
	sum := sha256.Sum256([]byte(file))
	if hex.EncodeToString(sum[:]) != doc["registry_sha256_hex"] {
		t.Fatal("registry_sha256_hex is not the SHA-256 of the registry bytes")
	}
	registry := decodeNumbers(t, file)
	envID := registry["env_class_id"].(string)
	forms := map[string]bool{}
	for _, raw := range doc["model_ids"].([]any) {
		row := raw.(map[string]any)
		entry := registry["models"].(map[string]any)[row["entry"].(string)]
		canonical, err := checkerCanonicalJSON([]any{envID, entry})
		if err != nil {
			t.Fatal(err)
		}
		id := sha256.Sum256(canonical)
		if row["model_id_hex"] != hex.EncodeToString(id[:]) {
			t.Fatalf("%v: model id differs", row["entry"])
		}
		object := entry.(map[string]any)
		speech := object["speech"].(map[string]any)
		form := speech["input"].(string)
		forms[form] = true
		if form == "phonemes" {
			continue
		}
		if speech["units"] != "weighted-v1" || len(speech["languages"].([]any)) == 0 || numberInt(t, object["samples_per_frame"]) <= 0 {
			t.Fatalf("%v: a qwen entry registers units weighted-v1, languages and samples_per_frame", row["entry"])
		}
		for _, spec := range object["specs"].([]any) {
			if numberInt(t, spec.(map[string]any)["max_frames"]) <= 0 {
				t.Fatalf("%v: every qwen spec registers max_frames", row["entry"])
			}
		}
	}
	if !forms["qwen-custom"] || !forms["qwen-design"] || !forms["qwen-clone"] {
		t.Fatalf("forms %v, want one entry per qwen form", forms)
	}
}

// File cases: whole frames, at most the tier's cap, and the tree of the speech contract.
func TestAnchorSpeechQwenFiles(t *testing.T) {
	doc := speechQwenFixture(t)
	registry := decodeNumbers(t, doc["registry_file_utf8"].(string))
	for _, raw := range doc["file_cases"].([]any) {
		c := raw.(map[string]any)
		entry := registry["models"].(map[string]any)[c["entry"].(string)].(map[string]any)
		spf := numberInt(t, entry["samples_per_frame"])
		var cap int64
		for _, spec := range entry["specs"].([]any) {
			if numberInt(t, spec.(map[string]any)["max_units"]) == numberInt(t, c["max_units"]) {
				cap = numberInt(t, spec.(map[string]any)["max_frames"])
			}
		}
		samples := numberInt(t, c["sample_frames"])
		accepted := samples%spf == 0 && samples/spf <= cap
		if accepted != c["accepted"].(bool) {
			t.Fatalf("%v: accepted = %v, vector says %v", c["name"], accepted, c["accepted"])
		}
		if !accepted {
			continue
		}
		chunk := numberInt(t, entry["speech"].(map[string]any)["chunk_samples"])
		if chunks := (samples + chunk - 1) / chunk; numberInt(t, c["chunks"]) != chunks || numberInt(t, c["leaf_count"]) != chunks+2 ||
			numberInt(t, c["file_leaf_index"]) != chunks+1 {
			t.Fatalf("%v: tree size", c["name"])
		}
		file := mustHex(t, c["file_hex"])
		if sum := sha256.Sum256(file); hex.EncodeToString(sum[:]) != c["file_sha256_hex"] || int64(len(file)) != 44+2*samples {
			t.Fatalf("%v: file bytes", c["name"])
		}
	}
}

func TestAnchorSpeechQwenUnits(t *testing.T) {
	doc := speechQwenFixture(t)
	for _, raw := range doc["units_cases"].([]any) {
		c := raw.(map[string]any)
		if got := qwenUnits(c["text"].(string)); got != numberInt(t, c["units"]) {
			t.Fatalf("units(%q) = %d, want %v", c["text"], got, c["units"])
		}
	}
}

func TestAnchorSpeechQwenRequests(t *testing.T) {
	doc := speechQwenFixture(t)
	inputs := map[string][]byte{}
	for _, raw := range doc["input_cases"].([]any) {
		c := raw.(map[string]any)
		bytes := mustHex(t, c["input_hex"])
		if sum := sha256.Sum256(bytes); hex.EncodeToString(sum[:]) != c["input_hash_hex"] {
			t.Fatalf("%v: input_hash_hex", c["name"])
		}
		if c["valid"] == false && c["reason"] == "" {
			t.Fatalf("%v: an invalid case names its reason", c["name"])
		}
		inputs[c["name"].(string)] = bytes
	}
	requests := 0
	for _, raw := range doc["request_cases"].([]any) {
		c := raw.(map[string]any)
		if c["request_json"] == nil || c["entry"] == nil && c["reason"] != nil {
			if c["reason"] == "" {
				t.Fatalf("%v: a refused case names its reason", c["name"])
			}
			continue
		}
		requests++
		var input, request map[string]any
		if err := json.Unmarshal(inputs[c["input_case"].(string)], &input); err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(strings.NewReader(c["request_json"].(string)))
		decoder.UseNumber()
		if err := decoder.Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request["request_id"] != c["task_id_hex"] || len(request) != len(input)+3 {
			t.Fatalf("%v: the request carries the input's members plus model, max_units and request_id", c["name"])
		}
		for k, v := range input {
			got, _ := json.Marshal(request[k])
			want, _ := json.Marshal(v)
			if k == "seed" {
				want = []byte(v.(string))
				got = []byte(request[k].(json.Number).String())
			}
			if string(got) != string(want) {
				t.Fatalf("%v: member %s = %s, want %s", c["name"], k, got, want)
			}
		}
		units := qwenUnits(input["text"].(string))
		max, _ := strconv.ParseInt(request["max_units"].(json.Number).String(), 10, 64)
		if units != numberInt(t, c["units"]) || units > max {
			t.Fatalf("%v: units %d (max %d), vector says %v", c["name"], units, max, c["units"])
		}
	}
	if requests == 0 {
		t.Fatal("no request case")
	}
}
