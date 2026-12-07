package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

// The speech generation vectors are recomputed here from their own inputs,
// written independently of the generator from
// docs/ANCHOR_SPEECH_GENERATION_V1.md.

func speechFixture(t *testing.T) map[string]any {
	t.Helper()
	return loadIntegratedFixture(t, "task", "anchor_speech_v1.json")
}

type speechRegistry struct {
	models  map[string]any
	entryOf map[string]string // model id -> entry name
}

func loadSpeechRegistry(t *testing.T, doc map[string]any) speechRegistry {
	t.Helper()
	file := doc["registry_file_utf8"].(string)
	sum := sha256.Sum256([]byte(file))
	if hex.EncodeToString(sum[:]) != doc["registry_sha256_hex"] {
		t.Fatal("registry_sha256_hex is not the SHA-256 of the registry bytes")
	}
	registry := decodeNumbers(t, file)
	if registry["format"] != "ivc-registry-1" {
		t.Fatalf("registry format %v", registry["format"])
	}
	envID := registry["env_class_id"].(string)
	checkEntryPortable(t, "env_class", registry["env_class"])
	envCanonical, err := checkerCanonicalJSON(registry["env_class"])
	if err != nil {
		t.Fatal(err)
	}
	if envSum := sha256.Sum256(envCanonical); hex.EncodeToString(envSum[:]) != envID {
		t.Fatal("env_class_id must be the checker canonical JSON hash of env_class")
	}
	out := speechRegistry{models: registry["models"].(map[string]any), entryOf: map[string]string{}}
	listed := registry["model_ids"].(map[string]any)
	rows := map[string]map[string]any{}
	for _, raw := range doc["model_ids"].([]any) {
		row := raw.(map[string]any)
		rows[row["entry"].(string)] = row
	}
	if len(listed) != len(out.models) || len(rows) != len(out.models) {
		t.Fatal("model_ids must name every entry")
	}
	sawSpeech := false
	for name, entry := range out.models {
		checkEntryPortable(t, name, entry)
		canonical, err := checkerCanonicalJSON([]any{envID, entry})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sum := sha256.Sum256(canonical)
		id := hex.EncodeToString(sum[:])
		row := rows[name]
		if listed[name] != id || row == nil || row["model_id_hex"] != id || row["env_class_id"] != envID ||
			row["checker_canonical_utf8"] != string(canonical) {
			t.Fatalf("%s: model id %s differs from the registry or the model_ids row", name, id)
		}
		out.entryOf[id] = name
		object := entry.(map[string]any)
		if object["kind"] != "speech" {
			continue
		}
		sawSpeech = true
		if _, has := object["calls_per_step"]; has {
			t.Fatalf("%s: a speech entry has no calls_per_step", name)
		}
		speech := object["speech"].(map[string]any)
		if speech["input"] != "phonemes" || numberInt(t, speech["sample_rate"]) <= 0 || numberInt(t, speech["channels"]) <= 0 ||
			numberInt(t, speech["chunk_samples"]) <= 0 || speech["alphabet"].(string) == "" {
			t.Fatalf("%s: malformed speech block", name)
		}
		voices := map[string]bool{}
		for _, voice := range speech["voices"].([]any) {
			if voice.(string) == "" || voices[voice.(string)] {
				t.Fatalf("%s: voices must be distinct and non-empty", name)
			}
			voices[voice.(string)] = true
		}
		if len(voices) == 0 {
			t.Fatalf("%s: no voice", name)
		}
		units, works := map[int64]bool{}, map[int64]bool{}
		for _, raw := range object["specs"].([]any) {
			spec := raw.(map[string]any)
			for _, absent := range []string{"width", "height", "frames", "steps"} {
				if _, has := spec[absent]; has {
					t.Fatalf("%s: a speech spec has no %s", name, absent)
				}
			}
			max := numberInt(t, spec["max_units"])
			if max <= 0 || units[max] || numberInt(t, spec["batch_cap"]) <= 0 {
				t.Fatalf("%s: max_units must be positive and unique", name)
			}
			units[max] = true
			if w, ok := spec["work_units"]; ok {
				if numberInt(t, w) <= 0 || works[numberInt(t, w)] {
					t.Fatalf("%s: work units must be positive and unique", name)
				}
				works[numberInt(t, w)] = true
			}
		}
	}
	if !sawSpeech || len(out.models) < 2 {
		t.Fatal("the registry must hold a speech entry and an entry of another kind")
	}
	return out
}

type speechInput struct{ phonemes, voice, seed string }

func parseSpeechInput(raw []byte) (speechInput, string) {
	if !utf8.Valid(raw) {
		return speechInput{}, "invalid_utf8"
	}
	parser := &jsonParser{data: raw}
	value, err := parser.value()
	parser.space()
	if err != nil || parser.pos != len(raw) {
		return speechInput{}, "not_json"
	}
	object, ok := value.(jsonObject)
	if !ok {
		return speechInput{}, "not_object"
	}
	members := map[string]any{}
	for _, member := range object {
		if _, dup := members[member.name]; dup {
			return speechInput{}, "duplicate_key"
		}
		members[member.name] = member.value
	}
	keys := []string{"phonemes", "voice", "seed"}
	for name := range members {
		if name != keys[0] && name != keys[1] && name != keys[2] {
			return speechInput{}, "unknown_key"
		}
	}
	for _, key := range keys {
		if _, ok := members[key]; !ok {
			return speechInput{}, "missing_key"
		}
	}
	strs := map[string]jsonString{}
	for _, key := range keys {
		text, ok := members[key].(jsonString)
		if !ok {
			return speechInput{}, "wrong_type"
		}
		strs[key] = text
	}
	for _, key := range keys {
		if !strs[key].valid {
			return speechInput{}, "invalid_utf8"
		}
	}
	if strs["phonemes"].text == "" {
		return speechInput{}, "phonemes_empty"
	}
	if strs["voice"].text == "" {
		return speechInput{}, "voice_empty"
	}
	seed := strs["seed"].text
	if seed == "" || strings.Trim(seed, "0123456789") != "" || (len(seed) > 1 && seed[0] == '0') {
		return speechInput{}, "seed_format"
	}
	if n, _ := new(big.Int).SetString(seed, 10); n.Cmp(new(big.Int).Lsh(big.NewInt(1), 63)) >= 0 {
		return speechInput{}, "seed_range"
	}
	return speechInput{phonemes: strs["phonemes"].text, voice: strs["voice"].text, seed: seed}, ""
}

func TestAnchorSpeechInputCases(t *testing.T) {
	doc := speechFixture(t)
	reasons := map[string]bool{}
	for _, raw := range doc["input_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		input := mustHex(t, row["input_hex"])
		if text, ok := row["input_utf8"].(string); ok && text != string(input) {
			t.Fatalf("%s: input_utf8 and input_hex differ", name)
		}
		sum := sha256.Sum256(input)
		if hex.EncodeToString(sum[:]) != row["input_hash_hex"] {
			t.Fatalf("%s: input_hash_hex is not the SHA-256 of the input bytes", name)
		}
		_, reason := parseSpeechInput(input)
		want, _ := row["reason"].(string)
		if reason != want || row["valid"] != (want == "") {
			t.Fatalf("%s: rule %q, vector says %q", name, reason, want)
		}
		reasons[want] = true
	}
	for _, reason := range []string{"", "invalid_utf8", "not_json", "not_object", "duplicate_key", "unknown_key",
		"missing_key", "wrong_type", "phonemes_empty", "voice_empty", "seed_format", "seed_range"} {
		if !reasons[reason] {
			t.Fatalf("no input case covers %q", reason)
		}
	}
}

// speechRequest applies section 4: the request, or the first refusal.
func speechRequest(t *testing.T, entryName string, entry map[string]any, taskType, w string, input speechInput, taskID []byte) (map[string]any, int, string) {
	t.Helper()
	var spec map[string]any
	for _, raw := range entry["specs"].([]any) {
		candidate := raw.(map[string]any)
		if units, ok := candidate["work_units"]; ok && units.(json.Number).String() == w {
			spec = candidate
		}
	}
	if spec == nil {
		return nil, 0, "work_units_not_registered"
	}
	if (entry["kind"] == "speech") != (taskType == "SPEECH_GENERATION") {
		return nil, 0, "spec_does_not_match_task_type"
	}
	speech := entry["speech"].(map[string]any)
	known := false
	for _, voice := range speech["voices"].([]any) {
		known = known || voice == input.voice
	}
	if !known {
		return nil, 0, "voice_not_registered"
	}
	alphabet := speech["alphabet"].(string)
	length := 0
	for _, r := range input.phonemes {
		if !strings.ContainsRune(alphabet, r) {
			return nil, 0, "phoneme_not_in_alphabet"
		}
		length++
	}
	max := numberInt(t, spec["max_units"])
	if int64(length) > max {
		return nil, 0, "length_not_in_spec"
	}
	for _, raw := range entry["specs"].([]any) {
		other := raw.(map[string]any)
		if _, open := other["work_units"]; !open {
			continue
		}
		if smaller := numberInt(t, other["max_units"]); smaller < max && smaller >= int64(length) {
			return nil, 0, "length_not_in_spec"
		}
	}
	return map[string]any{
		"model": entryName, "max_units": spec["max_units"], "request_id": hex.EncodeToString(taskID),
		"phonemes": input.phonemes, "voice": input.voice, "seed": json.Number(input.seed),
	}, length, ""
}

func TestAnchorSpeechRequests(t *testing.T) {
	doc := speechFixture(t)
	registry := loadSpeechRegistry(t, doc)
	inputs := map[string][]byte{}
	for _, raw := range doc["input_cases"].([]any) {
		row := raw.(map[string]any)
		inputs[row["name"].(string)] = mustHex(t, row["input_hex"])
	}
	reasons := map[string]bool{}
	for _, raw := range doc["request_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		entryName, ok := registry.entryOf[row["registration_hash_hex"].(string)]
		if !ok {
			t.Fatalf("%s: registration hash names no registry entry", name)
		}
		input, reason := parseSpeechInput(inputs[row["input_case"].(string)])
		if reason != "" {
			t.Fatalf("%s: input is invalid (%s)", name, reason)
		}
		want, length, reason := speechRequest(t, entryName, registry.models[entryName].(map[string]any),
			row["task_type"].(string), row["max_output_tokens"].(json.Number).String(), input, mustHex(t, row["task_id_hex"]))
		reasons[reason] = true
		if reason != "" {
			if row["request_json"] != nil || row["reason"] != reason {
				t.Fatalf("%s: there is no request (%s), vector says %v", name, reason, row["reason"])
			}
			continue
		}
		if row["reason"] != nil || numberInt(t, row["units"]) != int64(length) {
			t.Fatalf("%s: a request of %d units exists, vector says reason %v units %v", name, length, row["reason"], row["units"])
		}
		left, _ := checkerCanonicalJSON(decodeNumbers(t, row["request_json"].(string)))
		right, _ := checkerCanonicalJSON(want)
		if !bytes.Equal(left, right) || string(right) != row["request_json"] {
			t.Fatalf("%s: request %s, want %s", name, left, right)
		}
	}
	for _, reason := range []string{"", "work_units_not_registered", "spec_does_not_match_task_type", "voice_not_registered",
		"phoneme_not_in_alphabet", "length_not_in_spec"} {
		if !reasons[reason] {
			t.Fatalf("no request case covers %q", reason)
		}
	}
}

// canonicalWAVFrames returns the sample frame count of a canonical WAV of
// section 5, or false.
func canonicalWAVFrames(file []byte, channels, sampleRate uint64) (uint64, bool) {
	if len(file) < 45 {
		return 0, false
	}
	d := uint64(len(file) - 44)
	if d%(channels*2) != 0 || d > 1<<32-37 {
		return 0, false
	}
	header := []byte("RIFF")
	header = binary.LittleEndian.AppendUint32(header, uint32(36+d))
	header = append(header, "WAVEfmt "...)
	header = binary.LittleEndian.AppendUint32(header, 16)
	header = binary.LittleEndian.AppendUint16(header, 1)
	header = binary.LittleEndian.AppendUint16(header, uint16(channels))
	header = binary.LittleEndian.AppendUint32(header, uint32(sampleRate))
	header = binary.LittleEndian.AppendUint32(header, uint32(sampleRate*channels*2))
	header = binary.LittleEndian.AppendUint16(header, uint16(channels*2))
	header = binary.LittleEndian.AppendUint16(header, 16)
	header = append(header, "data"...)
	header = binary.LittleEndian.AppendUint32(header, uint32(d))
	if !bytes.Equal(file[:44], header) {
		return 0, false
	}
	return d / (channels * 2), true
}

func TestAnchorSpeechWAVCases(t *testing.T) {
	doc := speechFixture(t)
	valid, invalid := 0, 0
	for _, raw := range doc["wav_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		file := mustHex(t, row["file_hex"])
		frames, ok := canonicalWAVFrames(file, uint64(numberInt(t, row["channels"])), uint64(numberInt(t, row["sample_rate"])))
		if ok != row["valid"] {
			t.Fatalf("%s: canonical %v, vector says %v", name, ok, row["valid"])
		}
		if !ok {
			invalid++
			continue
		}
		valid++
		if uint64(numberInt(t, row["sample_frames"])) != frames || hex.EncodeToString(file[:44]) != row["header_hex"] {
			t.Fatalf("%s: sample frames or header differ", name)
		}
	}
	if valid < 2 || invalid < 8 {
		t.Fatal("expected valid and invalid WAV cases")
	}
}

func TestAnchorSpeechFilePaths(t *testing.T) {
	doc := speechFixture(t)
	counts := []int{}
	for _, raw := range doc["file_path_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		file := mustHex(t, row["file_hex"])
		frames, ok := canonicalWAVFrames(file, 1, 24000)
		chunk := uint64(numberInt(t, row["chunk_samples"]))
		if !ok || frames != uint64(numberInt(t, row["sample_frames"])) || chunk == 0 {
			t.Fatalf("%s: the file is not a canonical WAV of sample_frames frames", name)
		}
		chunks := (frames + chunk - 1) / chunk
		n, m := chunks+2, chunks+1
		if uint64(numberInt(t, row["chunks"])) != chunks || uint64(numberInt(t, row["leaf_count"])) != n ||
			uint64(numberInt(t, row["file_leaf_index"])) != m {
			t.Fatalf("%s: chunk count, leaf count or file leaf index differs", name)
		}
		counts = append(counts, int(chunks))
		fileSum := sha256.Sum256(file)
		if hex.EncodeToString(fileSum[:]) != row["file_sha256_hex"] {
			t.Fatalf("%s: file_sha256_hex", name)
		}
		requestID := hex.EncodeToString(mustHex(t, row["task_id_hex"]))
		preimage := append([]byte{0x00}, "AUD1"...)
		preimage = append(preimage, 0x04)
		preimage = binary.BigEndian.AppendUint32(preimage, uint32(len(requestID)))
		preimage = append(preimage, requestID...)
		preimage = binary.BigEndian.AppendUint32(preimage, 0)
		preimage = append(preimage, fileSum[:]...)
		leaf := sha256.Sum256(preimage)
		if hex.EncodeToString(leaf[:]) != row["file_leaf_hash_hex"] {
			t.Fatalf("%s: file leaf hash differs", name)
		}
		var path [][]byte
		for _, sibling := range row["output_file_path_hex"].([]any) {
			path = append(path, mustHex(t, sibling))
		}
		root, ok := rootFromAuditPath(leaf[:], m, n, path)
		if !ok || hex.EncodeToString(root) != row["anchor_root_hex"] {
			t.Fatalf("%s: the path does not lead to the anchor root", name)
		}
		// The tree size is part of the check: the same path read in a tree of
		// one more chunk must not reach the root.
		if root, ok := rootFromAuditPath(leaf[:], m+1, n+1, path); ok && hex.EncodeToString(root) == row["anchor_root_hex"] {
			t.Fatalf("%s: the path reaches the root in a larger tree", name)
		}
		tampered := append([][]byte(nil), path...)
		tampered[0] = append([]byte(nil), path[0]...)
		tampered[0][0] ^= 1
		if root, ok := rootFromAuditPath(leaf[:], m, n, tampered); ok && hex.EncodeToString(root) == row["anchor_root_hex"] {
			t.Fatalf("%s: a changed sibling still reaches the root", name)
		}
	}
	sort.Ints(counts)
	if len(counts) < 4 || counts[0] != 1 || counts[len(counts)-1] < 4 {
		t.Fatal("expected file path cases from one chunk to several")
	}
}

func TestAnchorSpeechGenerationParams(t *testing.T) {
	doc := speechFixture(t)
	vector := integratedVector(t, doc, "TRUEOPEN_TASK_GENERATION_PARAMS_V1")
	payload := decodeNumbers(t, vector["payload_utf8"].(string))
	w := numberInt(t, payload["max_output_tokens"])
	want := map[string]any{
		"decoding_params": map[string]any{
			"frequency_penalty_milli": 0, "presence_penalty_milli": 0, "repetition_penalty_ppm": 1000000,
			"sampling_enabled": false, "seed": 0, "stop_sequences": []any{}, "stop_token_ids": []any{},
			"temperature_milli": 0, "top_k": 0, "top_p_ppm": 1000000,
		},
		"generation_params_schema_version": 1, "max_output_duration": w * 10, "max_output_tokens": w,
		"model_id": payload["model_id"], "output_budget_bucket": payload["output_budget_bucket"],
		"profile_version": 1, "task_type": "SPEECH_GENERATION",
	}
	left, _ := canonicalJSONBytes(want)
	if string(left) != vector["payload_utf8"] || w <= 0 || numberInt(t, payload["output_budget_bucket"]) <= 0 {
		t.Fatalf("payload is not the fixed generation parameters of a speech order: %s", left)
	}
}
