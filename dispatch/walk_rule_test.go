package dispatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

func TestWalkRuleEntersTheProjectionOnlyWhenSet(t *testing.T) {
	const message = "task.v1.DispatchRecordV1"
	raw, err := os.ReadFile("../testdata/v1/task/dispatch_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct {
			Name      string `json:"name"`
			Digest    string `json:"digest_hex"`
			Preimage  string `json:"preimage_hex"`
			Protobuf  string `json:"protobuf_hex"`
			PublicKey string `json:"public_key_hex"`
			Signature string `json:"signature_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	unhex := func(value string) []byte {
		out, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	preimages := map[string][]byte{}
	var record []byte
	for _, row := range fixture.Vectors {
		if row.Name != "task_v1_dispatchrecordv1" && row.Name != "task_v1_dispatchrecordv1_with_walk_rule" {
			continue
		}
		preimage, err := SigningPreimage(message, unhex(row.Protobuf))
		if err != nil || hex.EncodeToString(preimage) != row.Preimage {
			t.Fatalf("%s: preimage %x, %v", row.Name, preimage, err)
		}
		digest, err := SigningDigest(message, unhex(row.Protobuf))
		if err != nil || hex.EncodeToString(digest[:]) != row.Digest {
			t.Fatalf("%s: digest %x, %v", row.Name, digest, err)
		}
		if err := VerifyDigestSignature(unhex(row.PublicKey), digest[:], unhex(row.Signature)); err != nil {
			t.Fatalf("%s: %v", row.Name, err)
		}
		preimages[row.Name] = preimage
		if row.Name == "task_v1_dispatchrecordv1" {
			record = unhex(row.Protobuf)
		}
	}
	unset := preimages["task_v1_dispatchrecordv1"]
	if len(unset) == 0 || !bytes.Equal(preimages["task_v1_dispatchrecordv1_with_walk_rule"], append(bytes.Clone(unset), FieldFrame(Uint32(2))...)) {
		t.Fatal("walk_rule must be the last frame and the only difference")
	}
	// Field 23, varint: the tag is two bytes.
	withRule := func(rule byte) []byte { return append(bytes.Clone(record), 23<<3&0x7f|0x80, 23<<3>>7, rule) }
	if _, err := SigningDigest(message, withRule(0)); !errors.Is(err, ErrDecode) {
		t.Fatalf("an encoded zero walk_rule was accepted: %v", err)
	}
	one, err := SigningPreimage(message, withRule(1))
	if err != nil || !bytes.Equal(one, append(bytes.Clone(unset), FieldFrame(Uint32(1))...)) {
		t.Fatalf("walk_rule 1: %x, %v", one, err)
	}
}
