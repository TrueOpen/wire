package auditmaterial

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type materialVectors struct {
	ChainID     string            `json:"chain_id"`
	TaskID      string            `json:"task_id_hex"`
	K           string            `json:"k_obj_hex"`
	IV          string            `json:"iv0_hex"`
	FPPreimage  string            `json:"key_fingerprint_preimage_hex"`
	FP          string            `json:"key_fingerprint_hex"`
	AAD         map[string]string `json:"chunk_aad_hex"`
	Nonce       map[string]string `json:"chunk_nonce_hex"`
	SingleChunk struct {
		Plaintext string `json:"plaintext_utf8"`
		Envelope  string `json:"envelope_hex"`
	} `json:"single_chunk_envelope"`
	TwoChunk struct {
		PlainBytes int    `json:"plaintext_bytes"`
		PlainSHA   string `json:"plaintext_sha256_hex"`
		EnvBytes   int    `json:"envelope_bytes"`
		EnvSHA     string `json:"envelope_sha256_hex"`
		Chunk1     string `json:"chunk1_hex"`
	} `json:"two_chunk_envelope"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPublishedMaterialVectors checks this package against the independently
// generated vectors of testdata/v1/task/audit_material_v1.json.
func TestPublishedMaterialVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "audit_material_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v materialVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var task [32]byte
	copy(task[:], mustHex(t, v.TaskID))
	key, err := KeyFromBytes(append(mustHex(t, v.K), mustHex(t, v.IV)...))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(mustHex(t, v.FPPreimage)); hex.EncodeToString(sum[:]) != v.FP {
		t.Fatal("published preimage does not hash to the published fingerprint")
	}
	if fp := Fingerprint(v.ChainID, task, key); hex.EncodeToString(fp[:]) != v.FP {
		t.Fatal("Fingerprint differs from the published vector")
	}
	for idx, want := range v.AAD {
		i, _ := strconv.ParseUint(idx, 10, 32)
		if got := hex.EncodeToString(ChunkAAD(v.ChainID, task, uint32(i))); got != want {
			t.Fatalf("aad %s", idx)
		}
		n := ChunkNonce(key.IV, uint32(i))
		if hex.EncodeToString(n[:]) != v.Nonce[idx] {
			t.Fatalf("nonce %s", idx)
		}
	}
	env, err := Seal(v.ChainID, task, key, []byte(v.SingleChunk.Plaintext))
	if err != nil || hex.EncodeToString(env) != v.SingleChunk.Envelope {
		t.Fatalf("single-chunk envelope differs: %v", err)
	}
	plain := make([]byte, v.TwoChunk.PlainBytes)
	for i := range plain {
		plain[i] = byte(i % 251)
	}
	if sum := sha256.Sum256(plain); hex.EncodeToString(sum[:]) != v.TwoChunk.PlainSHA {
		t.Fatal("two-chunk plaintext pattern")
	}
	env, err = Seal(v.ChainID, task, key, plain)
	if err != nil || len(env) != v.TwoChunk.EnvBytes {
		t.Fatalf("two-chunk envelope length: %v", err)
	}
	if sum := sha256.Sum256(env); hex.EncodeToString(sum[:]) != v.TwoChunk.EnvSHA {
		t.Fatal("two-chunk envelope differs")
	}
	if hex.EncodeToString(env[ChunkCipherSize:]) != v.TwoChunk.Chunk1 {
		t.Fatal("second chunk differs")
	}
	back, err := Open(v.ChainID, task, key, env)
	if err != nil || len(back) != len(plain) {
		t.Fatalf("open: %v", err)
	}
}
