package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The probe commitment fixture (C2 §6.3, C5 §3.1) pins three framed domains,
// the probe tree the Task Builder builds over them, the blinded empty root and
// the batch set root. The framed vectors are also checked by the generic
// walker; this test recomputes everything from the raw inputs with its own
// framing so the tree, the paths and the empty root - which the walker cannot
// reach - are pinned too.

type probeFixture struct {
	Vectors []struct {
		Name   string `json:"name"`
		Domain string `json:"domain"`
		Fields []struct {
			Name  string      `json:"name"`
			Type  string      `json:"type"`
			Hex   string      `json:"hex"`
			UTF8  string      `json:"utf8"`
			Value json.Number `json:"value"`
		} `json:"fields"`
		PreimageHex string `json:"preimage_hex"`
		DigestHex   string `json:"digest_hex"`
	} `json:"vectors"`
	ProbeTree probeTreeVector `json:"probe_tree"`
	BatchTree probeTreeVector `json:"batch_tree"`
	EmptyRoot struct {
		ChainID       string `json:"chain_id"`
		SlotHeight    uint64 `json:"slot_height"`
		BlindingNonce string `json:"blinding_nonce_hex"`
		ExpectedHex   string `json:"expected_hex"`
	} `json:"empty_root"`
}

type probeTreeVector struct {
	Leaves []string   `json:"leaf_digests_hex"`
	Root   string     `json:"probe_root_hex"`
	Proofs [][]string `json:"proofs_hex"`
}

func probeFrame(domain string, fields ...[]byte) []byte {
	var out []byte
	for _, part := range append([][]byte{[]byte(domain)}, fields...) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		out = append(append(out, size[:]...), part...)
	}
	return out
}

func probeNode(a, b []byte) []byte {
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	sum := sha256.Sum256(probeFrame("TRUEOPEN_PROBE_NODE_V1", a, b))
	return sum[:]
}

func probeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func loadProbeFixture(t *testing.T) probeFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "v1", "task", "probe_commitment_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture probeFixture
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestProbeCommitmentVectorsFollowTheRegistry(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "registry", "v1", "domains.json"))
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Domains []struct {
			Domain string   `json:"domain"`
			Fields []string `json:"fields"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	rows := map[string][]string{}
	for _, row := range registry.Domains {
		rows[row.Domain] = row.Fields
	}
	fixture := loadProbeFixture(t)
	seen := map[string]bool{}
	for _, vector := range fixture.Vectors {
		want, ok := rows[vector.Domain]
		if !ok {
			t.Fatalf("%s: domain %s is not registered", vector.Name, vector.Domain)
		}
		seen[vector.Domain] = true
		if len(vector.Fields) != len(want) {
			t.Fatalf("%s: %d fields, the registry lists %d", vector.Name, len(vector.Fields), len(want))
		}
		parts := make([][]byte, len(vector.Fields))
		for index, field := range vector.Fields {
			if field.Name != want[index] {
				t.Fatalf("%s: field %d is %q, the registry lists %q", vector.Name, index, field.Name, want[index])
			}
			switch field.Type {
			case "bytes":
				parts[index] = probeHex(t, field.Hex)
				if len(parts[index]) != 32 {
					t.Fatalf("%s: %s must be Hash32", vector.Name, field.Name)
				}
			case "string":
				parts[index] = []byte(field.UTF8)
			case "enum", "uint32":
				value, err := field.Value.Int64()
				if err != nil {
					t.Fatal(err)
				}
				parts[index] = binary.BigEndian.AppendUint32(nil, uint32(value))
			case "uint64":
				value, err := field.Value.Int64()
				if err != nil {
					t.Fatal(err)
				}
				parts[index] = binary.BigEndian.AppendUint64(nil, uint64(value))
			default:
				t.Fatalf("%s: unexpected field type %q", vector.Name, field.Type)
			}
		}
		preimage := probeFrame(vector.Domain, parts...)
		if hex.EncodeToString(preimage) != vector.PreimageHex {
			t.Fatalf("%s: preimage differs", vector.Name)
		}
		digest := sha256.Sum256(preimage)
		if hex.EncodeToString(digest[:]) != vector.DigestHex {
			t.Fatalf("%s: digest differs", vector.Name)
		}
		if vector.Domain == "TRUEOPEN_PROBE_NODE_V1" && bytes.Compare(parts[0], parts[1]) > 0 {
			t.Fatalf("%s: node children must be in raw byte order", vector.Name)
		}
	}
	for _, domain := range []string{"TRUEOPEN_PROBE_LEAF_V2", "TRUEOPEN_PROBE_NODE_V1", "TRUEOPEN_PROBE_BATCH_SET_V1"} {
		if !seen[domain] {
			t.Fatalf("no vector for %s", domain)
		}
	}
}

func TestProbeTreePathsAndEmptyRoot(t *testing.T) {
	fixture := loadProbeFixture(t)
	leafSet := map[string]bool{}
	for _, vector := range fixture.Vectors {
		if vector.Domain == "TRUEOPEN_PROBE_LEAF_V2" {
			leafSet[vector.DigestHex] = true
		}
	}
	for _, tree := range []probeTreeVector{fixture.ProbeTree, fixture.BatchTree} {
		if len(tree.Leaves) == 0 || len(tree.Proofs) != len(tree.Leaves) {
			t.Fatal("tree vector has no leaves or a path count that differs")
		}
		level := make([][]byte, len(tree.Leaves))
		for index, leaf := range tree.Leaves {
			if !leafSet[leaf] {
				t.Fatalf("tree leaf %d is not a published leaf vector", index)
			}
			level[index] = probeHex(t, leaf)
		}
		for len(level) > 1 {
			var next [][]byte
			for index := 0; index < len(level); index += 2 {
				if index+1 < len(level) {
					next = append(next, probeNode(level[index], level[index+1]))
				} else {
					next = append(next, level[index])
				}
			}
			level = next
		}
		if hex.EncodeToString(level[0]) != tree.Root {
			t.Fatalf("tree root is %x, want %s", level[0], tree.Root)
		}
		for index, leaf := range tree.Leaves {
			node := probeHex(t, leaf)
			for _, sibling := range tree.Proofs[index] {
				node = probeNode(node, probeHex(t, sibling))
			}
			if hex.EncodeToString(node) != tree.Root {
				t.Fatalf("path %d folds to %x, want %s", index, node, tree.Root)
			}
		}
	}
	empty := fixture.EmptyRoot
	preimage := append([]byte("TRUEOPEN_EMPTY_PROBE_ROOT_V1"), []byte(empty.ChainID)...)
	preimage = binary.BigEndian.AppendUint64(preimage, empty.SlotHeight)
	preimage = append(preimage, probeHex(t, empty.BlindingNonce)...)
	sum := sha256.Sum256(preimage)
	if hex.EncodeToString(sum[:]) != empty.ExpectedHex {
		t.Fatalf("empty root is %x, want %s", sum, empty.ExpectedHex)
	}
	// The batch set vector names the batch tree root.
	for _, vector := range fixture.Vectors {
		if vector.Domain != "TRUEOPEN_PROBE_BATCH_SET_V1" {
			continue
		}
		for _, field := range vector.Fields {
			if field.Name == "merkle_root" && field.Hex != fixture.BatchTree.Root {
				t.Fatal("batch set vector does not commit to the batch tree root")
			}
		}
	}
}

// The published file is exactly what the standard-library Python generator
// writes, so the vectors come from an implementation independent of the Go
// code in wire, node and nexus and can be regenerated by anyone.
func TestProbeCommitmentVectorsAreThePythonGeneratorOutput(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	out := filepath.Join(t.TempDir(), "probe_commitment_v1.json")
	cmd := exec.Command(python, filepath.Join("..", "probe-vectors", "gen_probe_commitment_v1.py"), out)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generator: %v\n%s", err, output)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "v1", "task", "probe_commitment_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("testdata/v1/task/probe_commitment_v1.json differs from the generator output")
	}
}
