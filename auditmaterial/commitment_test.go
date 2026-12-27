package auditmaterial

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestCommitmentDigestVector checks CommitmentSigningDigest against the
// published vector, and that every signed field moves the digest.
func TestCommitmentDigestVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "dispatch_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			MessageName string `json:"message_name"`
			DigestHex   string `json:"digest_hex"`
			Fields      []struct {
				Name   string `json:"name"`
				Hex    string `json:"hex"`
				UTF8   string `json:"utf8"`
				Bech32 string `json:"bech32"`
				Value  uint64 `json:"value"`
			} `json:"fields"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var c Commitment
	want := ""
	for _, v := range doc.Vectors {
		if v.MessageName != "task.v1.WorkerMaterialCommitmentV1" {
			continue
		}
		want = v.DigestHex
		for _, f := range v.Fields {
			b, err := hex.DecodeString(f.Hex)
			if err != nil {
				t.Fatal(err)
			}
			switch f.Name {
			case "schema_version":
				c.SchemaVersion = uint32(f.Value)
			case "chain_id":
				c.ChainID = f.UTF8
			case "task_id":
				copy(c.TaskID[:], b)
			case "worker_operator_address":
				c.WorkerOperatorAddress = f.Bech32
			case "material_bundle_hash":
				copy(c.MaterialBundleHash[:], b)
			case "material_size_bytes":
				c.MaterialSizeBytes = f.Value
			case "audit_key_fingerprint":
				copy(c.AuditKeyFingerprint[:], b)
			case "service_authorization_nonce":
				c.ServiceAuthorizationNonce = f.Value
			default:
				t.Fatalf("unexpected field %s", f.Name)
			}
		}
	}
	if want == "" {
		t.Fatal("no published commitment vector")
	}
	digest, err := CommitmentSigningDigest(c)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(digest[:]); got != want {
		t.Fatalf("commitment digest = %s, published %s", got, want)
	}
	for i, m := range []func(*Commitment){
		func(x *Commitment) { x.SchemaVersion++ }, func(x *Commitment) { x.ChainID += "x" },
		func(x *Commitment) { x.TaskID[3] ^= 1 }, func(x *Commitment) { x.WorkerOperatorAddress = testAddress(t, 0x43) },
		func(x *Commitment) { x.MaterialBundleHash[3] ^= 1 }, func(x *Commitment) { x.MaterialSizeBytes++ },
		func(x *Commitment) { x.AuditKeyFingerprint[0] ^= 1 }, func(x *Commitment) { x.ServiceAuthorizationNonce++ },
	} {
		changed := c
		m(&changed)
		other, err := CommitmentSigningDigest(changed)
		if err != nil {
			t.Fatal(err)
		}
		if other == digest {
			t.Fatalf("mutation %d left the digest unchanged", i)
		}
	}
}
