package dispatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

func TestAcceptHeightEntersTheProjectionOnlyWhenSet(t *testing.T) {
	const message = "task.v1.DispatchAcceptV1"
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
	accepts := map[string][]byte{}
	for _, row := range fixture.Vectors {
		if row.Name != "task_v1_dispatchacceptv1" && row.Name != "task_v1_dispatchacceptv1_with_accept_height" {
			continue
		}
		accept := unhex(row.Protobuf)
		preimage, err := SigningPreimage(message, accept)
		if err != nil || hex.EncodeToString(preimage) != row.Preimage {
			t.Fatalf("%s: preimage %x, %v", row.Name, preimage, err)
		}
		digest, err := SigningDigest(message, accept)
		if err != nil || hex.EncodeToString(digest[:]) != row.Digest {
			t.Fatalf("%s: digest %x, %v", row.Name, digest, err)
		}
		if err := VerifyDigestSignature(unhex(row.PublicKey), digest[:], unhex(row.Signature)); err != nil {
			t.Fatalf("%s: %v", row.Name, err)
		}
		accepts[row.Name] = preimage
		if row.Name == "task_v1_dispatchacceptv1" {
			zero := append(bytes.Clone(accept), 9<<3, 0)
			if _, err := SigningDigest(message, zero); !errors.Is(err, ErrDecode) {
				t.Fatalf("an encoded zero accept_height was accepted: %v", err)
			}
		}
	}
	unset, set := accepts["task_v1_dispatchacceptv1"], accepts["task_v1_dispatchacceptv1_with_accept_height"]
	if len(unset) == 0 || !bytes.Equal(set, append(bytes.Clone(unset), FieldFrame(Uint64(1200))...)) {
		t.Fatal("accept_height must be the last frame and the only difference")
	}
}
