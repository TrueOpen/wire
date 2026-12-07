package dispatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// The offer-stage read vector: an input request whose dispatch_accept_digest
// is ZERO32, projected, digested and signed like every input request, and
// equal to the accepted-path vector but for field 6 and the signature.
func TestPublishedOfferStageInputRead(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "dispatch_offer_input_read_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PrivateKey string `json:"test_private_key_hex"`
		Request    struct {
			Message   string `json:"message_name"`
			Protobuf  string `json:"protobuf_hex"`
			Preimage  string `json:"preimage_hex"`
			Digest    string `json:"digest_hex"`
			PublicKey string `json:"public_key_hex"`
			Signature string `json:"signature_hex"`
			Accepted  string `json:"accepted_path_vector"`
		} `json:"request"`
		Rules   []json.RawMessage `json:"builder_rules"`
		Answers []json.RawMessage `json:"worker_answers"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	r := v.Request
	pb := hexBytes(t, r.Protobuf)
	if err := ValidateMessage(r.Message, pb); err != nil {
		t.Fatal(err)
	}
	preimage, err := SigningPreimage(r.Message, pb)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(preimage) != r.Preimage {
		t.Fatal("preimage differs")
	}
	digest, err := SigningDigest(r.Message, pb)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(digest[:]) != r.Digest {
		t.Fatal("digest differs")
	}
	if err := VerifyDigestSignature(hexBytes(t, r.PublicKey), digest[:], hexBytes(t, r.Signature)); err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(hexBytes(t, v.PrivateKey))
	if !bytes.Equal(key.PubKey().SerializeCompressed(), hexBytes(t, r.PublicKey)) {
		t.Fatal("the test key is not the vector's")
	}
	zero := make([]byte, 32)
	if !bytes.HasSuffix(preimage, append(Uint64(32), zero...)) {
		t.Fatal("dispatch_accept_digest is not ZERO32")
	}
	var accepted *publishedVector
	for _, row := range published(t) {
		if row.Name == r.Accepted {
			row := row
			accepted = &row
		}
	}
	if accepted == nil {
		t.Fatalf("accepted-path vector %s not found", r.Accepted)
	}
	other, err := SigningPreimage(accepted.MessageName, hexBytes(t, accepted.Protobuf))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(other[:len(other)-32], preimage[:len(preimage)-32]) {
		t.Fatal("the offer-stage read differs from the accepted-path request in more than dispatch_accept_digest")
	}
	if len(v.Rules) == 0 || len(v.Answers) == 0 {
		t.Fatal("rules or answers missing")
	}
}
