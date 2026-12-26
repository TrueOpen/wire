package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"testing"
)

func TestCommittedFixtureManifest(t *testing.T) {
	if err := verify("../../testdata/v1/manifest.json"); err != nil {
		t.Fatalf("committed testdata/v1/manifest.json failed verification: %v", err)
	}
}

func p1EnsureMinDenoiseSteps(steps uint64, strength float64, maxSteps uint64) (uint64, float64) {
	effSteps := steps
	effStrength := strength
	if uint64(float64(effSteps)*effStrength) >= 1 {
		return effSteps, effStrength
	}
	stepCap := effSteps
	if maxSteps > stepCap {
		stepCap = maxSteps
	}
	if uint64(float64(stepCap)*effStrength) >= 1 {
		minSteps := uint64(math.Ceil(1.0 / effStrength))
		clamped := minSteps
		if clamped > stepCap {
			clamped = stepCap
		}
		if clamped > effSteps {
			effSteps = clamped
		}
		if uint64(float64(effSteps)*effStrength) < 1 && effSteps < stepCap {
			effSteps++
		}
	} else {
		effSteps = stepCap
	}
	for uint64(float64(effSteps)*effStrength) < 1 && effStrength < 1.0 {
		candidate := math.Nextafter(1.0/float64(effSteps), math.Inf(1))
		if candidate <= effStrength {
			candidate = math.Nextafter(effStrength, math.Inf(1))
		}
		if candidate > 1.0 {
			candidate = 1.0
		}
		effStrength = candidate
	}
	return effSteps, effStrength
}

func TestP1EffectiveStepsV21Vectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "p1_effective_steps_v21.json")
	if doc["version"] != "p1-effective-steps-v2.1" {
		t.Fatalf("unexpected version %v", doc["version"])
	}
	cases := doc["cases"].([]any)
	if len(cases) != 15 {
		t.Fatalf("expected 15 cases, got %d", len(cases))
	}
	for _, raw := range cases {
		row := raw.(map[string]any)
		name := row["name"].(string)
		mode := row["mode"].(string)
		requested := uint64(numberInt(t, row["requested_steps"]))
		maxSteps := uint64(numberInt(t, row["max_steps"]))
		defaultMilli := uint64(numberInt(t, row["default_strength_milli"]))

		var effSched, effDenoise, tStart uint64
		switch mode {
		case "txt2img":
			effSched = requested
			effDenoise = requested
			tStart = 0
		case "img2img":
			milli := defaultMilli
			if row["strength_milli"] != nil {
				milli = uint64(numberInt(t, row["strength_milli"]))
			}
			if uint64(numberInt(t, row["strength_milli_used"])) != milli {
				t.Fatalf("%s: strength_milli_used mismatch", name)
			}
			strength := float64(milli) / 1000.0
			var effStrength float64
			effSched, effStrength = p1EnsureMinDenoiseSteps(requested, strength, maxSteps)
			initTimestep := uint64(float64(effSched) * effStrength)
			if initTimestep > effSched {
				initTimestep = effSched
			}
			tStart = effSched - initTimestep
			effDenoise = effSched - tStart
		default:
			t.Fatalf("%s: unknown mode %q", name, mode)
		}

		if uint64(numberInt(t, row["effective_scheduler_steps"])) != effSched {
			t.Fatalf("%s: effective_scheduler_steps got %d, vector %v", name, effSched, row["effective_scheduler_steps"])
		}
		if uint64(numberInt(t, row["effective_denoise_steps"])) != effDenoise {
			t.Fatalf("%s: effective_denoise_steps got %d, vector %v", name, effDenoise, row["effective_denoise_steps"])
		}
		if uint64(numberInt(t, row["t_start"])) != tStart {
			t.Fatalf("%s: t_start got %d, vector %v", name, tStart, row["t_start"])
		}
		accepted := effDenoise >= 2
		if row["accepted"].(bool) != accepted {
			t.Fatalf("%s: accepted got %v, vector %v", name, accepted, row["accepted"])
		}
		if !accepted {
			if row["sampled_steps"] != nil {
				t.Fatalf("%s: rejected case must have null sampled_steps", name)
			}
			continue
		}
		checkSteps(t, name, diffusionSteps(t, row["positions_u64"].([]any), effDenoise), row["sampled_steps"].([]any))
	}
}

func p1IVC1LeafHash(leafType byte, requestID string, index uint32, digest [32]byte) [32]byte {
	buf := make([]byte, 0, 1+4+1+4+len(requestID)+4+32)
	buf = append(buf, 0x00)
	buf = append(buf, "IVC1"...)
	buf = append(buf, leafType)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(requestID)))
	buf = append(buf, requestID...)
	buf = binary.BigEndian.AppendUint32(buf, index)
	buf = append(buf, digest[:]...)
	return sha256.Sum256(buf)
}

func p1RFC6962Root(leaves [][32]byte) [32]byte {
	n := len(leaves)
	if n == 1 {
		return leaves[0]
	}
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	left := p1RFC6962Root(leaves[:k])
	right := p1RFC6962Root(leaves[k:])
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

func TestP1MM7AnchorTreeV21Vectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "p1_mm7_anchor_tree_v21.json")
	if doc["version"] != "p1-mm7-anchor-tree-v2.1" {
		t.Fatalf("unexpected version %v", doc["version"])
	}
	cases := doc["cases"].([]any)
	if len(cases) != 3 {
		t.Fatalf("expected 3 cases, got %d", len(cases))
	}
	for _, raw := range cases {
		row := raw.(map[string]any)
		name := row["name"].(string)
		requestID := row["request_id"].(string)
		steps := uint64(numberInt(t, row["steps"]))
		cps := uint64(numberInt(t, row["calls_per_step"]))
		leafCount := steps*cps + steps + 2
		if uint64(numberInt(t, row["leaf_count"])) != leafCount || leafCount < 6 {
			t.Fatalf("%s: leaf_count %d", name, leafCount)
		}

		inputBytes := []byte(row["order_input_utf8"].(string))
		inputSum := sha256.Sum256(inputBytes)
		if hex.EncodeToString(inputSum[:]) != row["input_sha256"] {
			t.Fatalf("%s: input_sha256 mismatch", name)
		}
		openingBytes := mustHex(t, row["opening_hex"])
		openingSum := sha256.Sum256(openingBytes)
		if hex.EncodeToString(openingSum[:]) != row["opening_sha256"] {
			t.Fatalf("%s: opening_sha256 mismatch", name)
		}
		fileBytes := mustHex(t, row["file_hex"])
		fileSum := sha256.Sum256(fileBytes)
		if hex.EncodeToString(fileSum[:]) != row["file_sha256"] {
			t.Fatalf("%s: file_sha256 mismatch", name)
		}

		leaves := make([][32]byte, leafCount)
		leaves[0] = p1IVC1LeafHash(0x06, requestID, 0, inputSum)
		for i := uint64(1); i < leafCount-1; i++ {
			leaves[i] = p1IVC1LeafHash(0x05, requestID, uint32(i), openingSum)
		}
		leaves[leafCount-1] = p1IVC1LeafHash(0x04, requestID, 0, fileSum)

		if hex.EncodeToString(leaves[0][:]) != row["leaf0_0x06_hex"] {
			t.Fatalf("%s: leaf0_0x06_hex mismatch", name)
		}
		if hex.EncodeToString(leaves[1][:]) != row["leaf1_0x05_hex"] {
			t.Fatalf("%s: leaf1_0x05_hex mismatch", name)
		}
		if hex.EncodeToString(leaves[leafCount-1][:]) != row["last_leaf_0x04_hex"] {
			t.Fatalf("%s: last_leaf_0x04_hex mismatch", name)
		}

		root := p1RFC6962Root(leaves)
		if hex.EncodeToString(root[:]) != row["anchor_root_hex"] {
			t.Fatalf("%s: anchor_root_hex got %x, want %v", name, root, row["anchor_root_hex"])
		}

		var path [][]byte
		for _, sibling := range row["file_audit_path_hex"].([]any) {
			path = append(path, mustHex(t, sibling))
		}
		pathRoot, ok := rootFromAuditPath(leaves[leafCount-1][:], leafCount-1, leafCount, path)
		if !ok || hex.EncodeToString(pathRoot) != row["anchor_root_hex"] {
			t.Fatalf("%s: file_audit_path_hex does not verify against anchor_root_hex", name)
		}

		// Tampering with raw input bytes must change leaves[0] and the root.
		badInputSum := sha256.Sum256(append(append([]byte(nil), inputBytes...), ' '))
		badLeaves := append([][32]byte(nil), leaves...)
		badLeaves[0] = p1IVC1LeafHash(0x06, requestID, 0, badInputSum)
		if p1RFC6962Root(badLeaves) == root {
			t.Fatalf("%s: tampering order input bytes left anchor root unchanged", name)
		}
	}
}

func validateIVOP1V21Opening(ivoBytes []byte, expectedWorkerModel, registeredDtype, verifierRuntimeDtype string, expectedSeed0 uint64) string {
	if registeredDtype != "fp32" && registeredDtype != "bf16" {
		return "VERIFIER_FAIL"
	}
	if verifierRuntimeDtype != registeredDtype {
		return "VERIFIER_FAIL"
	}
	if len(ivoBytes) < 12 || string(ivoBytes[:8]) != "IVOP1V21" {
		return "MINER_FAIL"
	}
	hdrLen := binary.BigEndian.Uint32(ivoBytes[8:12])
	if uint64(12)+uint64(hdrLen) > uint64(len(ivoBytes)) {
		return "MINER_FAIL"
	}
	hdrBytes := ivoBytes[12 : 12+hdrLen]
	payload := ivoBytes[12+hdrLen:]

	dec := json.NewDecoder(bytes.NewReader(hdrBytes))
	dec.UseNumber()
	var hdr map[string]any
	if err := dec.Decode(&hdr); err != nil {
		return "MINER_FAIL"
	}
	if hdr["schema"] != "trueopen.p1.ivo.v2_1" {
		return "MINER_FAIL"
	}
	modelIDStr, okModel := hdr["model_id"].(string)
	if !okModel || modelIDStr == "" || modelIDStr != expectedWorkerModel {
		return "MINER_FAIL"
	}
	orderIDStr, okOrder := hdr["order_id"].(string)
	if !okOrder || len(orderIDStr) != 64 {
		return "MINER_FAIL"
	}
	if _, err := hex.DecodeString(orderIDStr); err != nil {
		return "MINER_FAIL"
	}
	fileShaStr, okFileSha := hdr["file_sha256"].(string)
	if !okFileSha || len(fileShaStr) != 64 {
		return "MINER_FAIL"
	}
	if _, err := hex.DecodeString(fileShaStr); err != nil {
		return "MINER_FAIL"
	}
	tdRaw, ok := hdr["tensor_dtype"].(string)
	if !ok || (tdRaw != "fp32" && tdRaw != "bf16") || tdRaw != registeredDtype {
		return "MINER_FAIL"
	}
	elemBytes := 2
	if tdRaw == "fp32" {
		elemBytes = 4
	}
	numInt := func(v any) (int64, bool) {
		jn, ok := v.(json.Number)
		if !ok {
			return 0, false
		}
		i, err := strconv.ParseInt(jn.String(), 10, 64)
		return i, err == nil
	}
	modeStr, okMode := hdr["mode"].(string)
	if !okMode || (modeStr != "txt2img" && modeStr != "img2img") {
		return "MINER_FAIL"
	}
	if modeStr == "txt2img" {
		if hdr["strength_milli"] != nil {
			return "MINER_FAIL"
		}
	} else {
		sm, okSM := numInt(hdr["strength_milli"])
		if !okSM || sm <= 0 || sm > 1000 {
			return "MINER_FAIL"
		}
	}
	reqSteps, okRS := numInt(hdr["requested_steps"])
	effSched, okES := numInt(hdr["effective_scheduler_steps"])
	guidMilli, okGM := numInt(hdr["guidance_milli"])
	if !okRS || !okES || !okGM || reqSteps < 2 || effSched < 2 || guidMilli <= 0 {
		return "MINER_FAIL"
	}
	if _, hasNeg := hdr["negative_prompt"]; !hasNeg {
		return "MINER_FAIL"
	}
	if hdr["negative_prompt"] != nil {
		if _, okNP := hdr["negative_prompt"].(string); !okNP {
			return "MINER_FAIL"
		}
	}
	nImg, okN := numInt(hdr["n"])
	wPx, okW := numInt(hdr["width"])
	hPx, okH := numInt(hdr["height"])
	sEff, okS := numInt(hdr["effective_denoise_steps"])
	if !okN || !okW || !okH || !okS || nImg < 1 || nImg > 4 || wPx < 8 || hPx < 8 || wPx%8 != 0 || hPx%8 != 0 || sEff < 2 {
		return "MINER_FAIL"
	}
	wantSliceLen := int64(4) * (hPx / 8) * (wPx / 8) * int64(elemBytes)
	imgs, ok := hdr["images"].([]any)
	if !ok || int64(len(imgs)) != nImg {
		return "MINER_FAIL"
	}
	var cursor int64
	checkSlice := func(raw any) (string, bool) {
		m, ok := raw.(map[string]any)
		if !ok || m["dtype"] != tdRaw {
			return "", false
		}
		off, okO := numInt(m["offset"])
		ln, okL := numInt(m["length"])
		shaStr, okH := m["sha256"].(string)
		sh, okSh := m["shape"].([]any)
		if !okO || !okL || !okH || !okSh || len(sh) != 4 || off != cursor || ln != wantSliceLen || off+ln > int64(len(payload)) {
			return "", false
		}
		d0, ok0 := numInt(sh[0])
		d1, ok1 := numInt(sh[1])
		d2, ok2 := numInt(sh[2])
		d3, ok3 := numInt(sh[3])
		if !ok0 || !ok1 || !ok2 || !ok3 || d0 != 1 || d1 != 4 || d2 != hPx/8 || d3 != wPx/8 {
			return "", false
		}
		sum := sha256.Sum256(payload[off : off+ln])
		if hex.EncodeToString(sum[:]) != shaStr {
			return "", false
		}
		cursor += ln
		return shaStr, true
	}

	const int63Mask = (uint64(1) << 63) - 1
	for m := int64(0); m < nImg; m++ {
		im, ok := imgs[m].(map[string]any)
		if !ok {
			return "MINER_FAIL"
		}
		idx, okI := numInt(im["img_idx"])
		seedVal, okSeed := numInt(im["seed"])
		wantSeedM := (expectedSeed0 + uint64(m)) & int63Mask
		if !okI || idx != m || !okSeed || seedVal < 0 || uint64(seedVal) != wantSeedM {
			return "MINER_FAIL"
		}
		xin0Sha, okX := checkSlice(im["x_in_0"])
		if !okX {
			return "MINER_FAIL"
		}
		stepsArr, okSt := im["steps"].([]any)
		if !okSt || int64(len(stepsArr)) != sEff {
			return "MINER_FAIL"
		}
		prevSha := xin0Sha
		for s := int64(0); s < sEff; s++ {
			st, ok := stepsArr[s].(map[string]any)
			if !ok {
				return "MINER_FAIL"
			}
			sIdx, okSI := numInt(st["step_idx"])
			if !okSI || sIdx != s || st["x_in_sha256"] != prevSha {
				return "MINER_FAIL"
			}
			if _, okE := checkSlice(st["eps_cfg"]); !okE {
				return "MINER_FAIL"
			}
			xNext, okXN := st["x_next_sha256"].(string)
			x0Pred, okX0 := st["x0_pred_sha256"].(string)
			if !okXN || len(xNext) != 64 || !okX0 || len(x0Pred) != 64 {
				return "MINER_FAIL"
			}
			prevSha = xNext
		}
		zfinSha, okZ := checkSlice(im["z_final"])
		if !okZ || prevSha != zfinSha {
			return "MINER_FAIL"
		}
	}
	if cursor != int64(len(payload)) {
		return "MINER_FAIL"
	}
	return "VALID"
}

func TestP1IVOP1V21OpeningV21Vectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "p1_ivop1v21_opening_v21.json")
	if doc["version"] != "p1-ivop1v21-opening-v2.1" {
		t.Fatalf("unexpected version %v", doc["version"])
	}
	cases := doc["cases"].([]any)
	if len(cases) != 8 {
		t.Fatalf("expected 8 cases, got %d", len(cases))
	}
	for _, raw := range cases {
		row := raw.(map[string]any)
		name := row["name"].(string)
		ivoBytes := mustHex(t, row["ivo_hex"])
		sum := sha256.Sum256(ivoBytes)
		if hex.EncodeToString(sum[:]) != row["ivo_sha256"] {
			t.Fatalf("%s: ivo_sha256 mismatch", name)
		}
		hdrLen := int(numberInt(t, row["header_len"]))
		payLen := int(numberInt(t, row["payload_len"]))
		if 12+hdrLen+payLen != len(ivoBytes) {
			t.Fatalf("%s: 12+%d+%d != %d", name, hdrLen, payLen, len(ivoBytes))
		}
		if string(ivoBytes[12:12+hdrLen]) != row["header_utf8"].(string) {
			t.Fatalf("%s: header_utf8 mismatch", name)
		}
		seed0, err := strconv.ParseUint(row["seed0_dec"].(string), 10, 64)
		if err != nil {
			t.Fatalf("%s: seed0_dec: %v", name, err)
		}
		got := validateIVOP1V21Opening(
			ivoBytes,
			row["expected_worker_model"].(string),
			row["registered_dtype"].(string),
			row["verifier_runtime_dtype"].(string),
			seed0,
		)
		want := row["expected_outcome"].(string)
		if got != want {
			t.Fatalf("%s: outcome got %s, want %s", name, got, want)
		}
	}
}

func p1FrameHV1(domain string, payload []byte) string {
	buf := make([]byte, 0, 17+4+len(domain)+8+len(payload))
	buf = append(buf, "TRUEOPEN_FRAME_V1"...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(domain)))
	buf = append(buf, domain...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(payload)))
	buf = append(buf, payload...)
	sum := sha256.Sum256(buf)
	return "0x" + hex.EncodeToString(sum[:])
}

func TestDiffusionComponentSchemaV1Vectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "hub", "diffusion_component_schema_v1.json")
	if doc["schema"] != "trueopen.hub.diffusion_component_schema.v1" {
		t.Fatalf("unexpected schema %v", doc["schema"])
	}
	domain := doc["domain"].(string)
	if domain != "TRUEOPEN_DIFFUSION_COMPONENT_SCHEMA_V1" {
		t.Fatalf("unexpected domain %q", domain)
	}
	cases := doc["cases"].([]any)
	if len(cases) != 3 {
		t.Fatalf("expected 3 cases, got %d", len(cases))
	}
	for _, raw := range cases {
		row := raw.(map[string]any)
		name := row["name"].(string)
		canonBytes, err := checkerCanonicalJSON(row["component_schema"])
		if err != nil {
			t.Fatalf("%s: canonical JSON failed: %v", name, err)
		}
		if string(canonBytes) != row["canonical_json_utf8"].(string) {
			t.Fatalf("%s: canonical_json_utf8 got %q, want %q", name, string(canonBytes), row["canonical_json_utf8"])
		}
		gotHash := p1FrameHV1(domain, canonBytes)
		if gotHash != row["schema_hash"].(string) {
			t.Fatalf("%s: schema_hash got %s, want %v", name, gotHash, row["schema_hash"])
		}
	}
}
