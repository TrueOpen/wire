package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// The diffusion step-sampling vectors are recomputed here from their own
// inputs, written independently of the generator from
// docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md.

func diffusionFixture(t *testing.T) map[string]any {
	t.Helper()
	return loadIntegratedFixture(t, "task", "anchor_diffusion_v1.json")
}

func mustHex(t *testing.T, value any) []byte {
	t.Helper()
	text, _ := value.(string)
	decoded, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("%v is not hex: %v", value, err)
	}
	return decoded
}

// checkerCanonicalJSON is the checker's canonical form: sorted keys, no
// whitespace, null allowed, and only ", \ and U+0000..U+001F escaped, so
// non-ASCII and U+2028/U+2029 stay raw. Numbers keep their decimal text.
func checkerCanonicalJSON(value any) ([]byte, error) {
	var out bytes.Buffer
	var write func(any) error
	write = func(value any) error {
		switch v := value.(type) {
		case nil:
			out.WriteString("null")
		case bool:
			out.WriteString(strconv.FormatBool(v))
		case json.Number:
			if strings.ContainsAny(string(v), ".eE") {
				return errors.New("checker canonical JSON carries no floating-point number")
			}
			out.WriteString(string(v))
		case string:
			out.WriteByte('"')
			for _, r := range v {
				switch {
				case r == '"':
					out.WriteString(`\"`)
				case r == '\\':
					out.WriteString(`\\`)
				case r == '\b':
					out.WriteString(`\b`)
				case r == '\t':
					out.WriteString(`\t`)
				case r == '\n':
					out.WriteString(`\n`)
				case r == '\f':
					out.WriteString(`\f`)
				case r == '\r':
					out.WriteString(`\r`)
				case r < 0x20:
					out.WriteString(`\u00` + hex.EncodeToString([]byte{byte(r)}))
				default:
					out.WriteRune(r)
				}
			}
			out.WriteByte('"')
		case []any:
			out.WriteByte('[')
			for i, item := range v {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := write(item); err != nil {
					return err
				}
			}
			out.WriteByte(']')
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			out.WriteByte('{')
			for i, key := range keys {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := write(key); err != nil {
					return err
				}
				out.WriteByte(':')
				if err := write(v[key]); err != nil {
					return err
				}
			}
			out.WriteByte('}')
		default:
			return errors.New("unsupported JSON value")
		}
		return nil
	}
	err := write(value)
	return out.Bytes(), err
}

// checkEntryPortable enforces the registry entry restrictions every language
// needs to reproduce a model id: no floating-point number, no integer outside
// +-2^53 and only ASCII object keys.
func checkEntryPortable(t *testing.T, where string, value any) {
	t.Helper()
	limit := new(big.Int).Lsh(big.NewInt(1), 53)
	switch v := value.(type) {
	case json.Number:
		n, ok := new(big.Int).SetString(string(v), 10)
		if !ok {
			t.Fatalf("%s: %s is not an integer", where, v)
		}
		if new(big.Int).Abs(n).Cmp(limit) > 0 {
			t.Fatalf("%s: %s is outside +-2^53", where, v)
		}
	case []any:
		for i, item := range v {
			checkEntryPortable(t, where+"["+strconv.Itoa(i)+"]", item)
		}
	case map[string]any:
		for key, item := range v {
			for i := 0; i < len(key); i++ {
				if key[i] >= 0x80 {
					t.Fatalf("%s: key %q is not ASCII", where, key)
				}
			}
			checkEntryPortable(t, where+"."+key, item)
		}
	}
}

type diffusionRegistry struct {
	sha     string
	envID   string
	models  map[string]any
	idOf    map[string]string // entry name -> model id
	entryOf map[string]string // model id -> entry name
}

func loadDiffusionRegistry(t *testing.T, doc map[string]any) diffusionRegistry {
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
	out := diffusionRegistry{sha: doc["registry_sha256_hex"].(string), envID: envID,
		models: registry["models"].(map[string]any), idOf: map[string]string{}, entryOf: map[string]string{}}
	listed := registry["model_ids"].(map[string]any)
	if len(listed) != len(out.models) {
		t.Fatal("registry model_ids must name every entry")
	}
	for name, entry := range out.models {
		checkEntryPortable(t, name, entry)
		canonical, err := checkerCanonicalJSON([]any{envID, entry})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sum := sha256.Sum256(canonical)
		id := hex.EncodeToString(sum[:])
		if listed[name] != id {
			t.Fatalf("%s: model id %s, registry lists %v", name, id, listed[name])
		}
		out.idOf[name], out.entryOf[id] = id, name
		seen := map[string]bool{}
		for _, raw := range entry.(map[string]any)["specs"].([]any) {
			spec := raw.(map[string]any)
			if numberInt(t, spec["steps"]) < 2 {
				t.Fatalf("%s: a spec has fewer than 2 steps", name)
			}
			if w, ok := spec["work_units"]; ok {
				if numberInt(t, w) <= 0 {
					t.Fatalf("%s: work units must be positive", name)
				}
				if seen[w.(json.Number).String()] {
					t.Fatalf("%s: work units %v appear twice", name, w)
				}
				seen[w.(json.Number).String()] = true
			}
		}
	}
	return out
}

func TestAnchorDiffusionModelIDs(t *testing.T) {
	doc := diffusionFixture(t)
	registry := loadDiffusionRegistry(t, doc)
	rows := doc["model_ids"].([]any)
	if len(rows) != len(registry.models) {
		t.Fatal("model_ids must list every registry entry")
	}
	sawRawSeparator := false
	for _, raw := range rows {
		row := raw.(map[string]any)
		name := row["entry"].(string)
		canonical, err := checkerCanonicalJSON([]any{registry.envID, registry.models[name]})
		if err != nil {
			t.Fatal(err)
		}
		if string(canonical) != row["checker_canonical_utf8"] || row["env_class_id"] != registry.envID {
			t.Fatalf("%s: checker canonical bytes differ", name)
		}
		if row["model_id_hex"] != registry.idOf[name] {
			t.Fatalf("%s: model_id_hex differs from the recomputed id", name)
		}
		if strings.ContainsRune(string(canonical), '\u2028') {
			sawRawSeparator = true
			var value any
			decoder := json.NewDecoder(bytes.NewReader(canonical))
			decoder.UseNumber()
			if err := decoder.Decode(&value); err != nil {
				t.Fatal(err)
			}
			wire, err := canonicalJSONBytes(value)
			if err != nil || bytes.Equal(wire, canonical) ||
				!bytes.Equal(bytes.ReplaceAll(wire, []byte(`\u2028`), []byte("\u2028")), canonical) {
				t.Fatal("the checker form must differ from wire canonical JSON exactly by the raw U+2028")
			}
		}
	}
	if !sawRawSeparator {
		t.Fatal("one entry must carry a raw U+2028 to separate the checker form from wire canonical JSON")
	}
}

// diffusionInput is the parsed order input.
type diffusionInput struct {
	prompt, negative, seed string
	guidance               string // integer text
}

// jsonParser is a strict RFC 8259 reader that keeps member order, duplicate
// names, number text and string validity, which encoding/json does not.
type jsonParser struct {
	data []byte
	pos  int
}

type jsonMember struct {
	name  string
	value any
}

type jsonObject []jsonMember

type jsonString struct {
	text  string
	valid bool // false when an escape decodes to an unpaired surrogate
}

type jsonNumber string

var errNotJSON = errors.New("not_json")

func (p *jsonParser) space() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) value() (any, error) {
	p.space()
	if p.pos >= len(p.data) {
		return nil, errNotJSON
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		p.pos++
		var object jsonObject
		p.space()
		if p.pos < len(p.data) && p.data[p.pos] == '}' {
			p.pos++
			return object, nil
		}
		for {
			p.space()
			if p.pos >= len(p.data) || p.data[p.pos] != '"' {
				return nil, errNotJSON
			}
			name, err := p.str()
			if err != nil {
				return nil, err
			}
			p.space()
			if p.pos >= len(p.data) || p.data[p.pos] != ':' {
				return nil, errNotJSON
			}
			p.pos++
			item, err := p.value()
			if err != nil {
				return nil, err
			}
			object = append(object, jsonMember{name: name.text, value: item})
			p.space()
			if p.pos >= len(p.data) {
				return nil, errNotJSON
			}
			if p.data[p.pos] == '}' {
				p.pos++
				return object, nil
			}
			if p.data[p.pos] != ',' {
				return nil, errNotJSON
			}
			p.pos++
		}
	case c == '[':
		p.pos++
		var array []any
		p.space()
		if p.pos < len(p.data) && p.data[p.pos] == ']' {
			p.pos++
			return array, nil
		}
		for {
			item, err := p.value()
			if err != nil {
				return nil, err
			}
			array = append(array, item)
			p.space()
			if p.pos >= len(p.data) {
				return nil, errNotJSON
			}
			if p.data[p.pos] == ']' {
				p.pos++
				return array, nil
			}
			if p.data[p.pos] != ',' {
				return nil, errNotJSON
			}
			p.pos++
		}
	case c == '"':
		return p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		for _, literal := range []string{"true", "false", "null"} {
			if bytes.HasPrefix(p.data[p.pos:], []byte(literal)) {
				p.pos += len(literal)
				switch literal {
				case "true":
					return true, nil
				case "false":
					return false, nil
				}
				return nil, nil
			}
		}
		return nil, errNotJSON
	}
}

func (p *jsonParser) str() (jsonString, error) {
	p.pos++ // opening quote
	var out []rune
	valid := true
	for {
		if p.pos >= len(p.data) {
			return jsonString{}, errNotJSON
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return jsonString{text: string(out), valid: valid}, nil
		case c < 0x20:
			return jsonString{}, errNotJSON
		case c == '\\':
			if p.pos+1 >= len(p.data) {
				return jsonString{}, errNotJSON
			}
			p.pos++
			switch e := p.data[p.pos]; e {
			case '"', '\\', '/':
				out = append(out, rune(e))
				p.pos++
			case 'b':
				out = append(out, '\b')
				p.pos++
			case 'f':
				out = append(out, '\f')
				p.pos++
			case 'n':
				out = append(out, '\n')
				p.pos++
			case 'r':
				out = append(out, '\r')
				p.pos++
			case 't':
				out = append(out, '\t')
				p.pos++
			case 'u':
				unit, ok := p.hex4(p.pos + 1)
				if !ok {
					return jsonString{}, errNotJSON
				}
				p.pos += 5
				switch {
				case utf16.IsSurrogate(rune(unit)) && unit < 0xdc00:
					low, ok := uint16(0), false
					if p.pos+1 < len(p.data) && p.data[p.pos] == '\\' && p.data[p.pos+1] == 'u' {
						low, ok = p.hex4(p.pos + 2)
					}
					if ok && low >= 0xdc00 && low <= 0xdfff {
						out = append(out, utf16.DecodeRune(rune(unit), rune(low)))
						p.pos += 6
					} else {
						valid = false
					}
				case utf16.IsSurrogate(rune(unit)):
					valid = false
				default:
					out = append(out, rune(unit))
				}
			default:
				return jsonString{}, errNotJSON
			}
		default:
			r, size := utf8.DecodeRune(p.data[p.pos:])
			out = append(out, r)
			p.pos += size
		}
	}
}

func (p *jsonParser) hex4(at int) (uint16, bool) {
	if at+4 > len(p.data) {
		return 0, false
	}
	value, err := strconv.ParseUint(string(p.data[at:at+4]), 16, 16)
	return uint16(value), err == nil
}

func (p *jsonParser) number() (jsonNumber, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
	}
	digits := func() int {
		n := 0
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
			n++
		}
		return n
	}
	first := p.pos
	if n := digits(); n == 0 || (n > 1 && p.data[first] == '0') {
		return "", errNotJSON
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if digits() == 0 {
			return "", errNotJSON
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if digits() == 0 {
			return "", errNotJSON
		}
	}
	return jsonNumber(p.data[start:p.pos]), nil
}

// parseDiffusionInput applies the input rules in contract order and returns
// the first rule broken, or the fields.
func parseDiffusionInput(raw []byte) (diffusionInput, string) {
	if !utf8.Valid(raw) {
		return diffusionInput{}, "invalid_utf8"
	}
	parser := &jsonParser{data: raw}
	value, err := parser.value()
	parser.space()
	if err != nil || parser.pos != len(raw) {
		return diffusionInput{}, "not_json"
	}
	object, ok := value.(jsonObject)
	if !ok {
		return diffusionInput{}, "not_object"
	}
	members := map[string]any{}
	for _, member := range object {
		if _, dup := members[member.name]; dup {
			return diffusionInput{}, "duplicate_key"
		}
		members[member.name] = member.value
	}
	keys := []string{"prompt", "negative_prompt", "seed", "guidance_milli"}
	for name := range members {
		known := false
		for _, key := range keys {
			known = known || name == key
		}
		if !known {
			return diffusionInput{}, "unknown_key"
		}
	}
	for _, key := range keys {
		if _, ok := members[key]; !ok {
			return diffusionInput{}, "missing_key"
		}
	}
	strs := map[string]jsonString{}
	for _, key := range keys[:3] {
		text, ok := members[key].(jsonString)
		if !ok {
			return diffusionInput{}, "wrong_type"
		}
		strs[key] = text
	}
	guidance, ok := members["guidance_milli"].(jsonNumber)
	if !ok || strings.ContainsAny(string(guidance), ".eE") {
		return diffusionInput{}, "wrong_type"
	}
	for _, key := range keys[:3] {
		if !strs[key].valid {
			return diffusionInput{}, "invalid_utf8"
		}
	}
	if strs["prompt"].text == "" {
		return diffusionInput{}, "prompt_empty"
	}
	seed := strs["seed"].text
	if seed == "" || strings.Trim(seed, "0123456789") != "" || (len(seed) > 1 && seed[0] == '0') {
		return diffusionInput{}, "seed_format"
	}
	if n, _ := new(big.Int).SetString(seed, 10); n.Cmp(new(big.Int).Lsh(big.NewInt(1), 63)) >= 0 {
		return diffusionInput{}, "seed_range"
	}
	g, _ := new(big.Int).SetString(string(guidance), 10)
	if g.Cmp(big.NewInt(1000)) <= 0 || g.Cmp(big.NewInt(20000)) > 0 {
		return diffusionInput{}, "guidance_range"
	}
	return diffusionInput{prompt: strs["prompt"].text, negative: strs["negative_prompt"].text, seed: seed, guidance: string(guidance)}, ""
}

func TestAnchorDiffusionInputCases(t *testing.T) {
	doc := diffusionFixture(t)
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
		_, reason := parseDiffusionInput(input)
		want, _ := row["reason"].(string)
		if reason != want || row["valid"] != (want == "") {
			t.Fatalf("%s: rule %q, vector says %q", name, reason, want)
		}
		reasons[want] = true
	}
	for _, reason := range []string{"", "invalid_utf8", "not_json", "not_object", "duplicate_key", "unknown_key",
		"missing_key", "wrong_type", "prompt_empty", "seed_format", "seed_range", "guidance_range"} {
		if !reasons[reason] {
			t.Fatalf("no input case covers %q", reason)
		}
	}
}

func TestAnchorDiffusionRequests(t *testing.T) {
	doc := diffusionFixture(t)
	registry := loadDiffusionRegistry(t, doc)
	inputs := map[string][]byte{}
	for _, raw := range doc["input_cases"].([]any) {
		row := raw.(map[string]any)
		inputs[row["name"].(string)] = mustHex(t, row["input_hex"])
	}
	for _, raw := range doc["request_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		entryName, ok := registry.entryOf[row["registration_hash_hex"].(string)]
		if !ok {
			t.Fatalf("%s: registration hash names no registry entry", name)
		}
		w := row["max_output_tokens"].(json.Number).String()
		taskType := row["task_type"].(string)
		if taskType != "IMAGE_GENERATION" && taskType != "VIDEO_GENERATION" {
			t.Fatalf("%s: task type %s", name, taskType)
		}
		var spec map[string]any
		for _, rawSpec := range registry.models[entryName].(map[string]any)["specs"].([]any) {
			candidate := rawSpec.(map[string]any)
			if units, ok := candidate["work_units"]; ok && units.(json.Number).String() == w {
				spec = candidate
			}
		}
		reason := ""
		switch {
		case spec == nil:
			reason = "work_units_not_registered"
		case (spec["frames"] == nil) != (taskType == "IMAGE_GENERATION"):
			// An image order takes a spec without frames, a video order one with them.
			reason = "spec_does_not_match_task_type"
		}
		if reason != "" {
			if row["request_json"] != nil || row["reason"] != reason {
				t.Fatalf("%s: there is no request (%s), vector says %v", name, reason, row["reason"])
			}
			continue
		}
		input, reason := parseDiffusionInput(inputs[row["input_case"].(string)])
		if reason != "" {
			t.Fatalf("%s: input is invalid (%s)", name, reason)
		}
		taskID := mustHex(t, row["task_id_hex"])
		got := decodeNumbers(t, row["request_json"].(string))
		milli, _ := strconv.ParseFloat(input.guidance, 64)
		guidance, err := got["guidance"].(json.Number).Float64()
		if err != nil || guidance != milli/1000 {
			t.Fatalf("%s: guidance %v is not guidance_milli / 1000", name, got["guidance"])
		}
		delete(got, "guidance")
		want := map[string]any{
			"request_id": hex.EncodeToString(taskID), "model": entryName,
			"width": spec["width"], "height": spec["height"], "frames": spec["frames"], "steps": spec["steps"],
			"prompt": input.prompt, "negative_prompt": input.negative, "seed": json.Number(input.seed),
		}
		left, _ := checkerCanonicalJSON(got)
		right, _ := checkerCanonicalJSON(want)
		if !bytes.Equal(left, right) {
			t.Fatalf("%s: request %s, want %s", name, left, right)
		}
	}
}

func diffusionSteps(t *testing.T, positions []any, steps uint64) [2]uint64 {
	t.Helper()
	if len(positions) != 2 || steps < 2 {
		t.Fatal("a version-3 audit has two positions and at least two steps")
	}
	var values [2]uint64
	for i, raw := range positions {
		value, err := strconv.ParseUint(raw.(string), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		values[i] = value
	}
	half := steps / 2
	return [2]uint64{values[0] % half, half + values[1]%(steps-half)}
}

func checkSteps(t *testing.T, name string, got [2]uint64, want []any) {
	t.Helper()
	if len(want) != 2 || numberInt(t, want[0]) != int64(got[0]) || numberInt(t, want[1]) != int64(got[1]) || got[0] >= got[1] {
		t.Fatalf("%s: steps %v, vector says %v", name, got, want)
	}
}

func TestAnchorDiffusionSampling(t *testing.T) {
	doc := diffusionFixture(t)
	for _, raw := range doc["sample_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		beacon, taskID := mustHex(t, row["sample_beacon_hex"]), mustHex(t, row["task_id_hex"])
		if len(beacon) != 32 || len(taskID) != 32 {
			t.Fatalf("%s: beacon and task id are 32 bytes", name)
		}
		h := sha256.Sum256(append(append([]byte("IVC-SAMPLE-1"), beacon...), hex.EncodeToString(taskID)...))
		positions := row["positions"].([]any)
		for i, want := range []uint64{binary.BigEndian.Uint64(h[0:8]), binary.BigEndian.Uint64(h[8:16])} {
			if positions[i] != strconv.FormatUint(want, 10) {
				t.Fatalf("%s: position %d is %d, vector says %v", name, i, want, positions[i])
			}
		}
		checkSteps(t, name, diffusionSteps(t, positions, uint64(numberInt(t, row["steps"]))), row["sampled_steps"].([]any))
	}
	for _, raw := range doc["step_mapping_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		checkSteps(t, name, diffusionSteps(t, row["positions"].([]any), uint64(numberInt(t, row["steps"]))), row["sampled_steps"].([]any))
	}
}

// rootFromAuditPath recomputes an RFC 6962 root from leaf m of an n-leaf tree
// (RFC 9162 section 2.1.3.2).
func rootFromAuditPath(leaf []byte, m, n uint64, path [][]byte) ([]byte, bool) {
	if m >= n {
		return nil, false
	}
	fn, sn, r := m, n-1, leaf
	node := func(left, right []byte) []byte {
		sum := sha256.Sum256(append(append([]byte{0x01}, left...), right...))
		return sum[:]
	}
	for _, p := range path {
		if sn == 0 {
			return nil, false
		}
		if fn&1 == 1 || fn == sn {
			r = node(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = node(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return r, sn == 0
}

func TestAnchorDiffusionFilePaths(t *testing.T) {
	doc := diffusionFixture(t)
	for _, raw := range doc["file_path_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		steps, calls := uint64(numberInt(t, row["steps"])), uint64(numberInt(t, row["calls_per_step"]))
		n, m := steps*calls+steps+2, steps*calls+steps+1
		if uint64(numberInt(t, row["leaf_count"])) != n || uint64(numberInt(t, row["file_leaf_index"])) != m {
			t.Fatalf("%s: leaf count or file leaf index differs", name)
		}
		file := mustHex(t, row["file_hex"])
		fileSum := sha256.Sum256(file)
		if hex.EncodeToString(fileSum[:]) != row["file_sha256_hex"] {
			t.Fatalf("%s: file_sha256_hex", name)
		}
		requestID := hex.EncodeToString(mustHex(t, row["task_id_hex"]))
		preimage := append([]byte{0x00}, "IVC1"...)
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
		tampered := append([][]byte(nil), path...)
		tampered[0] = append([]byte(nil), path[0]...)
		tampered[0][0] ^= 1
		if root, ok := rootFromAuditPath(leaf[:], m, n, tampered); ok && hex.EncodeToString(root) == row["anchor_root_hex"] {
			t.Fatalf("%s: a changed sibling still reaches the root", name)
		}
	}
}

func TestAnchorDiffusionGenerationParams(t *testing.T) {
	doc := diffusionFixture(t)
	hub := loadIntegratedFixture(t, "hub", "model_profile_diffusion_v1.json")
	modelID := integratedVector(t, hub, "TRUEOPEN_MODEL_ID_V1")["digest_hex"].(string)
	seen := map[string]bool{}
	for _, raw := range doc["vectors"].([]any) {
		vector := raw.(map[string]any)
		if vector["domain"] != "TRUEOPEN_TASK_GENERATION_PARAMS_V1" {
			continue
		}
		payload := decodeNumbers(t, vector["payload_utf8"].(string))
		taskType := payload["task_type"].(string)
		w := numberInt(t, payload["max_output_tokens"])
		want := map[string]any{
			"decoding_params": map[string]any{
				"frequency_penalty_milli": 0, "presence_penalty_milli": 0, "repetition_penalty_ppm": 1000000,
				"sampling_enabled": false, "seed": 0, "stop_sequences": []any{}, "stop_token_ids": []any{},
				"temperature_milli": 0, "top_k": 0, "top_p_ppm": 1000000,
			},
			"generation_params_schema_version": 1, "max_output_duration": w * 10, "max_output_tokens": w,
			"model_id": "0x" + modelID, "output_budget_bucket": payload["output_budget_bucket"],
			"profile_version": 1, "task_type": taskType,
		}
		left, _ := canonicalJSONBytes(want)
		if string(left) != vector["payload_utf8"] || numberInt(t, payload["output_budget_bucket"]) <= 0 {
			t.Fatalf("%s: payload is not the fixed diffusion generation parameters", vector["name"])
		}
		seen[taskType] = true
	}
	if !seen["IMAGE_GENERATION"] || !seen["VIDEO_GENERATION"] {
		t.Fatal("expected an image and a video generation params vector")
	}
}

func TestDiffusionProfileRegistrationChain(t *testing.T) {
	doc := loadIntegratedFixture(t, "hub", "model_profile_diffusion_v1.json")
	registry := loadDiffusionRegistry(t, diffusionFixture(t))
	manifest := doc["manifest"].(map[string]any)
	projection := doc["projection"].(map[string]any)

	manifestBytes, err := canonicalJSONBytes(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestVector := integratedVector(t, doc, "TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1")
	if string(manifestBytes) != manifestVector["payload_utf8"] {
		t.Fatal("manifest vector is not canonical JSON of the published manifest")
	}
	for _, block := range []string{"output_decoding", "tool_calling", "reasoning_parsing"} {
		if _, ok := manifest[block]; ok {
			t.Fatalf("a diffusion manifest has no %s block", block)
		}
	}
	if numberInt(t, manifest["manifest_version"]) != 1 {
		t.Fatal("manifest_version must be 1")
	}

	ivc := manifest["ivc_registry"].(map[string]any)
	entryID := registry.idOf[ivc["entry"].(string)]
	if ivc["model_id"] != "0x"+entryID || ivc["registry_sha256"] != "0x"+registry.sha || ivc["env_class_id"] != registry.envID {
		t.Fatal("ivc_registry does not name the published registry and entry")
	}
	evidence := integratedVector(t, doc, "TRUEOPEN_EVIDENCE_SCHEMA_V1")
	requirements := integratedField(t, evidence, "requirements")["fields"].([]any)
	if len(requirements) != 2 {
		t.Fatal("a diffusion evidence schema has exactly one requirement")
	}
	requirement := requirements[1].(map[string]any)["fields"].([]any)
	if len(requirement) != 4 || numberInt(t, requirement[0].(map[string]any)["value"]) != 5 ||
		numberInt(t, requirement[1].(map[string]any)["value"]) != 3 ||
		requirement[3].(map[string]any)["hex"] != entryID {
		t.Fatal("the requirement must be WORKER_ANCHOR_OPENING version 3 carrying the entry's model id")
	}

	for key, source := range doc["manifest_projection"].(map[string]any) {
		path := source.(string)
		if strings.HasPrefix(path, "(") {
			continue
		}
		fromManifest, ok := resolvePath(manifest, path)
		if !ok {
			t.Fatalf("manifest_projection %s names missing manifest member %s", key, path)
		}
		left, _ := canonicalJSONBytes(fromManifest)
		right, _ := canonicalJSONBytes(projection[key])
		if !bytes.Equal(left, right) {
			t.Fatalf("projection %s does not equal manifest %s", key, path)
		}
	}
	golden := loadIntegratedFixture(t, "hub", "model_profile_canonical_v3.json")["canonical_projection"].(map[string]any)
	if len(projection) != len(golden) || len(doc["manifest_projection"].(map[string]any)) != len(golden) {
		t.Fatal("the diffusion projection must have exactly the projection fields")
	}
	for key := range golden {
		if _, ok := projection[key]; !ok {
			t.Fatalf("projection lacks %s", key)
		}
	}
	modelID := integratedVector(t, doc, "TRUEOPEN_MODEL_ID_V1")["digest_hex"].(string)
	verification := projection["verification_profile"].(map[string]any)
	checks := map[string]bool{
		"model_id":             projection["model_id"] == "0x"+modelID,
		"manifest_hash":        projection["manifest_hash"] == "0x"+manifestVector["digest_hex"].(string),
		"evidence_schema_hash": verification["evidence_schema_hash"] == "0x"+evidence["digest_hex"].(string),
		"runtime_class":        projection["runtime_class"] == "DIFFUSION_STEP_SAMPLE_V1",
		"judgment":             verification["judgment_function_version"] == "IVC_STEP_SAMPLE_V1",
		"canonical_encoding":   verification["canonical_encoding_version"] == "RAW_FILE_SHA256_V1",
		"aggregate_proof":      verification["metric_aggregate_proof_version"] == "",
		"token_scope":          verification["token_scope"] == "UNSPECIFIED",
		"required_top_k":       numberInt(t, projection["required_top_k"]) == 0,
		"parsers":              len(projection["tool_call_parser"].(map[string]any)) == 0 && len(projection["reasoning_parser"].(map[string]any)) == 0,
	}
	for name, ok := range checks {
		if !ok {
			t.Fatalf("projection %s is not the diffusion value", name)
		}
	}
	projectionVector := integratedVector(t, doc, "TRUEOPEN_MODEL_CHAIN_PROJECTION_V3")
	encoded, _ := canonicalJSONBytes(projection)
	if string(encoded) != projectionVector["payload_utf8"] {
		t.Fatal("projection vector is not canonical JSON of the published projection")
	}
	registration, _ := canonicalJSONBytes(map[string]any{
		"chain_id":              doc["chain_id"],
		"chain_projection_hash": "0x" + projectionVector["digest_hex"].(string),
		"manifest_hash":         projection["manifest_hash"],
		"profile_version":       projection["profile_version"],
		"proposer_address":      doc["proposer_address"],
	})
	if string(registration) != integratedVector(t, doc, "TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3")["payload_utf8"] {
		t.Fatal("registration payload does not frame this projection and manifest")
	}
}

func TestProofVerdictVersion3Vectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "anchor_panel_round_v1.json")
	named := map[string]map[string]any{}
	for _, raw := range doc["vectors"].([]any) {
		vector := raw.(map[string]any)
		named[vector["name"].(string)] = vector
	}
	base := named["proof_verdict_result"]
	for name, want := range map[string]struct {
		verdict, positions int64
		abstain            bool
	}{
		"proof_verdict_result_v3_reject_unjudged_position": {verdict: 2, positions: 2},
		"proof_verdict_result_v3_abstain":                  {verdict: 3, abstain: true},
	} {
		vector := named[name]
		if vector == nil {
			t.Fatalf("missing %s", name)
		}
		fields := vector["fields"].([]any)
		wantFields := len(base["fields"].([]any))
		if want.abstain {
			wantFields++
		}
		if len(fields) != wantFields {
			t.Fatalf("%s: %d fields, want %d", name, len(fields), wantFields)
		}
		if integratedField(t, vector, "proof_hash")["hex"] != integratedField(t, vector, "opening_hash")["hex"] {
			t.Fatalf("%s: a version-3 proof hash is the opening hash", name)
		}
		if numberInt(t, integratedField(t, vector, "verdict")["value"]) != want.verdict {
			t.Fatalf("%s: verdict", name)
		}
		positions := mustHex(t, integratedField(t, vector, "position_verdicts")["hex"])
		if int64(binary.BigEndian.Uint32(positions)) != want.positions || len(positions) != 4+12*int(want.positions) {
			t.Fatalf("%s: position verdict count", name)
		}
		if want.abstain {
			last := fields[len(fields)-1].(map[string]any)
			if last["name"] != "abstain_reason" || numberInt(t, last["value"]) == 0 {
				t.Fatalf("%s: an abstention frames a non-zero abstain_reason last", name)
			}
		}
	}
}
