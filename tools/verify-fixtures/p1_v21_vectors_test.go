package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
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
