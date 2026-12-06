package dispatch

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type publishedVector struct {
	Name        string `json:"name"`
	MessageName string `json:"message_name"`
	Protobuf    string `json:"protobuf_hex"`
	Preimage    string `json:"preimage_hex"`
	Digest      string `json:"digest_hex"`
	Signature   string `json:"signature_hex"`
	PublicKey   string `json:"public_key_hex"`
}

func published(t *testing.T) []publishedVector {
	t.Helper()
	var vectors []publishedVector
	for _, name := range []string{"dispatch_v1.json", "builder_sync_v1.json", "content_encryption_v1.json"} {
		raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", name))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Vectors []publishedVector `json:"vectors"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		vectors = append(vectors, doc.Vectors...)
	}
	return vectors
}

func hexBytes(t *testing.T, s string) []byte {
	t.Helper()
	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPublishedSigningProjections(t *testing.T) {
	covered := map[string]bool{}
	for _, row := range published(t) {
		if row.MessageName == "" {
			continue
		}
		t.Run(row.Name, func(t *testing.T) {
			raw := hexBytes(t, row.Protobuf)
			preimage, err := SigningPreimage(row.MessageName, raw)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(preimage) != row.Preimage {
				t.Fatal("Go projection differs from the independently encoded fields")
			}
			digest, err := SigningDigest(row.MessageName, raw)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(digest[:]) != row.Digest {
				t.Fatal("published digest mismatch")
			}
			if row.Signature != "" {
				if err = VerifyDigestSignature(hexBytes(t, row.PublicKey), digest[:], hexBytes(t, row.Signature)); err != nil {
					t.Fatal(err)
				}
			}
			unknown := append(append([]byte(nil), raw...), 0xf8, 0x3e, 1)
			if _, err = SigningDigest(row.MessageName, unknown); err == nil {
				t.Fatal("unknown field survived signing projection")
			}
			covered[row.MessageName] = true
		})
	}
	if len(covered) != len(signingDomains) {
		t.Fatal("a signed message has no published vector")
	}
}

func TestPublishedFullPoolOrder(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "dispatch_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Order struct {
			ChainID    string           `json:"chain_id"`
			TaskID     string           `json:"task_id"`
			Height     uint64           `json:"reference_height"`
			Randomness string           `json:"randomness"`
			Members    []WeightedMember `json:"members"`
			Attempts   uint32           `json:"max_attempts"`
			Order      []uint32         `json:"order"`
		} `json:"weighted_order"`
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	copy(random[:], hexBytes(t, doc.Order.Randomness))
	order, err := DrawOrder(doc.Order.ChainID, random, doc.Order.Members, doc.Order.Attempts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, doc.Order.Order) {
		t.Fatal("draw differs from the independent SHA-256/rejection-sampling vector")
	}
}

func TestTypedEvidenceUsesCurrentProofBindingWithoutLiveState(t *testing.T) {
	var row publishedVector
	for _, v := range published(t) {
		if v.MessageName == "nexus.v1.OpenVerifyV1" && row.MessageName == "" {
			row = v
		}
	}
	a := hexBytes(t, row.Protobuf)
	output := bytes.Repeat([]byte{0x92}, 32)
	d, err := decode(row.MessageName, a, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := bytes.Replace(a, d[6][0].bytes, output, 1)
	digest, err := SigningDigest(row.MessageName, b)
	if err != nil {
		t.Fatal(err)
	}
	key := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{1}, 32))
	b = bytes.Replace(b, hexBytes(t, row.Signature), SignDigest(key, digest), 1)
	branch := []byte{8, 1}
	branch = append(branch, wireBytes(2, a)...)
	branch = append(branch, wireBytes(3, b)...)
	proof := append([]byte{8, 2}, wireBytes(2, branch)...)
	opts := EvidenceVerifyOptions{ChainID: "trueopen-phase1-vector-1", LookupProofKey: func(signer ServiceProofSigner) (ProofKeyBinding, error) {
		return ProofKeyBinding{PublicKey: hexBytes(t, row.PublicKey), ServiceAuthorizationNonce: 1, Status: ProofKeyRevoked}, nil
	}}
	verified, err := VerifyBuilderEvidenceV2(proof, opts)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Kind != EvidenceKindProposalEquivocation || verified.MessageA.Scope.TaskID != verified.MessageB.Scope.TaskID {
		t.Fatal("wrong proof scope")
	}
	otherSignature := alternateProof(key, verified.MessageA.SigningDigest)
	if bytes.Equal(otherSignature, hexBytes(t, row.Signature)) {
		t.Fatal("alternate proof must be distinct")
	}
	otherA := bytes.Replace(a, hexBytes(t, row.Signature), otherSignature, 1)
	otherBranch := append([]byte{8, 1}, wireBytes(2, otherA)...)
	otherBranch = append(otherBranch, wireBytes(3, b)...)
	other, err := VerifyBuilderEvidenceV2(append([]byte{8, 2}, wireBytes(2, otherBranch)...), opts)
	if err != nil || other.ContentDigest != verified.ContentDigest {
		t.Fatal("valid alternate signature changed objective identity", err)
	}
	swapped := []byte{8, 1}
	swapped = append(swapped, wireBytes(2, b)...)
	swapped = append(swapped, wireBytes(3, a)...)
	reverse, err := VerifyBuilderEvidenceV2(append([]byte{8, 2}, wireBytes(2, swapped)...), opts)
	if err != nil || reverse.ContentDigest != verified.ContentDigest {
		t.Fatal("pair ordering changes evidence identity", err)
	}
	wrongChain := opts
	wrongChain.ChainID = "another-chain"
	if _, err = VerifyBuilderEvidenceV2(proof, wrongChain); err == nil {
		t.Fatal("cross-chain proof accepted")
	}
	rotated := opts
	rotated.LookupProofKey = func(ServiceProofSigner) (ProofKeyBinding, error) {
		return ProofKeyBinding{PublicKey: hexBytes(t, row.PublicKey), ServiceAuthorizationNonce: 2, Status: ProofKeyActive}, nil
	}
	if _, err = VerifyBuilderEvidenceV2(proof, rotated); err == nil {
		t.Fatal("rotated historical proof binding accepted")
	}
	revoked := opts
	revoked.LookupProofKey = func(ServiceProofSigner) (ProofKeyBinding, error) {
		return ProofKeyBinding{PublicKey: hexBytes(t, row.PublicKey), ServiceAuthorizationNonce: 1, Status: ProofKeyRevoked}, nil
	}
	if _, err = VerifyBuilderEvidenceV2(proof, revoked); err != nil {
		t.Fatal("revoked current Builder proof identity was lost", err)
	}
}

func TestEncryptedDispatchShapeValidation(t *testing.T) {
	var hrPlain, respEnc, noticeEnc, syncEnc, claimEnc, claimHashEnc, vkpManEnc []byte
	var respEncPub []byte
	for _, row := range published(t) {
		if row.Name == "standing_handraise" || (row.MessageName == "task.v1.StandingHandraiseV1" && len(hrPlain) == 0) {
			hrPlain = hexBytes(t, row.Protobuf)
		}
		if row.Name == "dispatch_input_response_v1_encrypted" {
			respEnc = hexBytes(t, row.Protobuf)
			respEncPub = hexBytes(t, row.PublicKey)
		}
		if row.Name == "dispatch_offer_notice_v1" {
			noticeEnc = hexBytes(t, row.Protobuf)
		}
		if row.Name == "builder_sync_v1_encrypted_output" {
			syncEnc = hexBytes(t, row.Protobuf)
		}
		if row.Name == "input_unavailable_claim_v1" {
			claimEnc = hexBytes(t, row.Protobuf)
		}
		if row.Name == "input_unavailable_claim_v1_hash_mismatch" {
			claimHashEnc = hexBytes(t, row.Protobuf)
		}
		if row.Name == "verifier_key_package_manifest_v1" {
			vkpManEnc = hexBytes(t, row.Protobuf)
		}
	}
	if len(hrPlain) == 0 || len(respEnc) == 0 || len(noticeEnc) == 0 || len(syncEnc) == 0 || len(claimEnc) == 0 || len(claimHashEnc) == 0 || len(vkpManEnc) == 0 {
		t.Fatal("missing required published dispatch fixtures")
	}

	// Schema 1 StandingHandraiseV1 must reject encryption_supported=true AND explicit default encryption_supported=false!
	badV1True := append(append([]byte(nil), hrPlain...), 0x60, 0x01)
	if err := ValidateMessage("task.v1.StandingHandraiseV1", badV1True); err == nil {
		t.Fatal("schema 1 standing handraise accepted encryption_supported=true")
	}
	badV1ExplicitFalse := append(append([]byte(nil), hrPlain...), 0x60, 0x00)
	if err := ValidateMessage("task.v1.StandingHandraiseV1", badV1ExplicitFalse); err == nil {
		t.Fatal("schema 1 standing handraise accepted explicit default encryption_supported=false tag")
	}
	badV1EmptyPub := append(append([]byte(nil), hrPlain...), 0x6a, 0x00)
	if err := ValidateMessage("task.v1.StandingHandraiseV1", badV1EmptyPub); err == nil {
		t.Fatal("schema 1 standing handraise accepted explicit empty recipient_pubkey tag")
	}

	// Schema 2 with encryption_supported=true and truncated OR off-curve 65-byte pubkey must reject.
	badV2 := []byte{0x08, 0x02, 0x60, 0x01}
	badV2 = append(badV2, wireBytes(13, bytes.Repeat([]byte{0x04}, 33))...)
	if err := ValidateMessage("task.v1.StandingHandraiseV1", badV2); err == nil {
		t.Fatal("schema 2 standing handraise accepted 33-byte recipient_pubkey")
	}
	offCurve := make([]byte, 65)
	offCurve[0] = 0x04
	offCurve[64] = 0x01
	badV2OffCurve := append([]byte{0x08, 0x02, 0x60, 0x01}, wireBytes(13, offCurve)...)
	if err := ValidateMessage("task.v1.StandingHandraiseV1", badV2OffCurve); err == nil {
		t.Fatal("schema 2 standing handraise accepted off-curve 65-byte recipient_pubkey")
	}

	// Schema 2 with encryption_supported=false and non-empty recipient_pubkey must reject.
	badPubNoEnc := append([]byte{0x08, 0x02}, wireBytes(13, offCurve)...)
	if err := ValidateMessage("task.v1.StandingHandraiseV1", badPubNoEnc); err == nil {
		t.Fatal("standing handraise accepted recipient_pubkey when encryption_supported=false")
	}

	// SelectedVerifierV1 with off-curve recipient_pubkey must reject.
	badSelVer := append(wireBytes(1, []byte("trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz")), wireBytes(4, offCurve)...)
	if err := ValidateMessage("task.v1.SelectedVerifierV1", badSelVer); err == nil {
		t.Fatal("SelectedVerifierV1 accepted off-curve recipient_pubkey")
	}

	// Encrypted DispatchInputResponseV1 chunk 0: stripping key_package, delivery_receipt, or attestation must reject!
	decResp, err := decode("nexus.v1.DispatchInputResponseV1", respEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	rebuildResp := func(includeKP, includeReceipt, includeAttest, mutateKP bool) []byte {
		var out []byte
		out = append(out, wireBytes(1, bytesAt(decResp, 1))...)
		out = append(out, wireBytes(2, bytesAt(decResp, 2))...)
		out = append(out, wireBytes(3, bytesAt(decResp, 3))...)
		out = append(out, 0x20)
		out = binary.AppendUvarint(out, scalarAt(decResp, 4))
		out = append(out, wireBytes(5, bytesAt(decResp, 5))...)
		out = append(out, 0x30, 0x00, 0x38, 0x01)
		out = append(out, wireBytes(8, bytesAt(decResp, 8))...)
		out = append(out, 0x48, 0x01)
		out = append(out, wireBytes(10, bytesAt(decResp, 10))...)
		if includeKP {
			kp := append([]byte(nil), bytesAt(decResp, 11)...)
			if mutateKP {
				// Flip a byte inside ciphertext (field 2 of KeyPackageV1)
				kp[len(kp)-10] ^= 0x01
			}
			out = append(out, wireBytes(11, kp)...)
		}
		if includeReceipt {
			out = append(out, wireBytes(12, bytesAt(decResp, 12))...)
		}
		if includeAttest {
			out = append(out, wireBytes(13, bytesAt(decResp, 13))...)
		}
		return out
	}
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", rebuildResp(true, false, true, false)); err == nil {
		t.Fatal("encrypted input chunk 0 accepted missing delivery_receipt")
	}
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", rebuildResp(false, true, true, false)); err == nil {
		t.Fatal("encrypted input chunk 0 accepted missing key_package")
	}
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", rebuildResp(true, true, false, false)); err == nil {
		t.Fatal("encrypted input chunk 0 accepted missing salted_generation_params_attestation")
	}
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", rebuildResp(false, false, false, false)); err == nil {
		t.Fatal("encrypted input chunk 0 accepted all attachments stripped")
	}
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", rebuildResp(true, true, true, true)); err == nil {
		t.Fatal("encrypted input chunk 0 accepted key_package mismatching key_package_hash")
	}

	// VerifyTicketBoundDispatchProof on published encrypted DispatchInputResponseV1 + embedded ticket from DispatchOfferNoticeV1
	decNotice, err := decode("nexus.v1.DispatchOfferNoticeV1", noticeEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	ticketRaw := bytesAt(decNotice, 3)
	// Verify handraise leaf admission invariant + Merkle inclusion + VRF proof on published DispatchOfferNoticeV1!
	decTicket, err := decode("task.v1.DispatchTicketV1", ticketRaw, 1)
	if err != nil {
		t.Fatal(err)
	}
	decRoot, err := decode("task.v1.SignedHandraiseRootV1", bytesAt(decNotice, 4), 1)
	if err != nil {
		t.Fatal(err)
	}
	decProof, err := decode("task.v1.HandraiseInclusionProofV1", bytesAt(decNotice, 5), 1)
	if err != nil {
		t.Fatal(err)
	}
	decLeaf, err := decode("task.v1.HandraiseRootLeafV1", bytesAt(decProof, 1), 2)
	if err != nil {
		t.Fatal(err)
	}
	hrDigest, err := SigningDigest("task.v1.StandingHandraiseV1", bytesAt(decLeaf, 1))
	if err != nil {
		t.Fatal(err)
	}
	leafDigest, err := HandraiseLeafDigest(hrDigest, scalarAt(decLeaf, 2) != 0, uint32(scalarAt(decLeaf, 3)), scalarAt(decLeaf, 4))
	if err != nil {
		t.Fatalf("DispatchOfferNoticeV1 embedded handraise leaf violates canonical invariant: %v", err)
	}
	var rootHash [32]byte
	copy(rootHash[:], bytesAt(decRoot, 6))
	if !VerifyHandraiseProof(rootHash, leafDigest, uint32(scalarAt(decProof, 2)), uint32(scalarAt(decRoot, 5)), nil) {
		t.Fatal("DispatchOfferNoticeV1 handraise inclusion proof failed")
	}
	dispRaw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "dispatch_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var dispDoc struct {
		VRF       map[string]string `json:"vrf"`
		EpochSeed struct {
			EpochSeedHex string `json:"epoch_seed_hex"`
		} `json:"epoch_seed_derivation"`
	}
	if err := json.Unmarshal(dispRaw, &dispDoc); err != nil {
		t.Fatal(err)
	}
	vrfAlpha := HashFields("TRUEOPEN_DISPATCH_VRF_INPUT_V1",
		bytesAt(decTicket, 2), Uint64(scalarAt(decTicket, 10)),
		hexBytes(t, dispDoc.EpochSeed.EpochSeedHex),
		bytesAt(decTicket, 5), Uint64(scalarAt(decTicket, 6)))
	if err := VerifyDispatchVRF(hexBytes(t, dispDoc.VRF["public_key_hex"]), vrfAlpha[:], bytesAt(decTicket, 12), bytesAt(decTicket, 11)); err != nil {
		t.Fatalf("DispatchOfferNoticeV1 VRF proof failed: %v", err)
	}

	proofOpts := ProofKeyOptions{LookupProofKey: func(ServiceProofSigner) (ProofKeyBinding, error) {
		return ProofKeyBinding{PublicKey: respEncPub, ServiceAuthorizationNonce: 1, Status: ProofKeyActive}, nil
	}}
	if err := VerifyTicketBoundDispatchProof("trueopen-phase1-vector-1", "nexus.v1.DispatchInputResponseV1", respEnc, ticketRaw, proofOpts); err != nil {
		t.Fatalf("VerifyTicketBoundDispatchProof failed on valid encrypted input response: %v", err)
	}
	// Re-signed internally-consistent cross-scope DispatchInputResponseV1 (wrong task_id vs ticket)
	// MUST pass ValidateMessage and hit VerifyTicketBoundDispatchProof's ticket task_id check!
	altKey := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{0x42}, 32))
	altOpts := ProofKeyOptions{LookupProofKey: func(ServiceProofSigner) (ProofKeyBinding, error) {
		return ProofKeyBinding{PublicKey: altKey.PubKey().SerializeCompressed(), ServiceAuthorizationNonce: 1, Status: ProofKeyActive}, nil
	}}
	wrongTaskID := bytes.Repeat([]byte{0xee}, 32)
	decRcpt, err := decode("task.v1.BuilderInputKeyDeliveryReceiptV1", bytesAt(decResp, 12), 1)
	if err != nil {
		t.Fatal(err)
	}
	decAtt, err := decode("task.v1.SaltedGenerationParamsAttestationV1", bytesAt(decResp, 13), 1)
	if err != nil {
		t.Fatal(err)
	}
	wrongTaskAtt := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decAtt, 2)),
		wireBytes(3, wrongTaskID),
		wireBytes(4, bytesAt(decAtt, 4)),
		wireBytes(5, bytesAt(decAtt, 5)),
		wireBytes(6, bytesAt(decAtt, 6)),
		wireBytes(7, bytesAt(decAtt, 7)),
		{0x40, byte(scalarAt(decAtt, 8))},
		wireBytes(9, bytesAt(decAtt, 9)),
	}, nil)
	decWrongTaskAtt, err := decode("task.v1.SaltedGenerationParamsAttestationV1", wrongTaskAtt, 1)
	if err != nil {
		t.Fatal(err)
	}
	wrongTaskAttDig := deliveredSaltedParamsAttestationDigest(decWrongTaskAtt)
	resignedRcptUnsigned := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decRcpt, 2)),
		wireBytes(3, wrongTaskID),
		wireBytes(4, bytesAt(decRcpt, 4)),
		wireBytes(5, bytesAt(decRcpt, 5)),
		binary.AppendUvarint([]byte{0x30}, scalarAt(decRcpt, 6)),
		wireBytes(7, bytesAt(decRcpt, 7)),
		wireBytes(8, bytesAt(decRcpt, 8)),
		{0x48, 0x01},
		wireBytes(11, wrongTaskAttDig[:]),
	}, nil)
	rcptDig, err := SigningDigest("task.v1.BuilderInputKeyDeliveryReceiptV1", resignedRcptUnsigned)
	if err != nil {
		t.Fatal(err)
	}
	resignedRcpt := append(resignedRcptUnsigned, wireBytes(10, SignDigest(altKey, rcptDig))...)
	wrongTaskRespUnsigned := bytes.Join([][]byte{
		wireBytes(1, wrongTaskID),
		wireBytes(2, bytesAt(decResp, 2)),
		wireBytes(3, bytesAt(decResp, 3)),
		binary.AppendUvarint([]byte{0x20}, scalarAt(decResp, 4)),
		wireBytes(5, bytesAt(decResp, 5)),
		{0x30, 0x00, 0x38, 0x01, 0x48, 0x01},
		wireBytes(10, bytesAt(decResp, 10)),
		wireBytes(11, bytesAt(decResp, 11)),
		wireBytes(12, resignedRcpt),
		wireBytes(13, wrongTaskAtt),
	}, nil)
	wtDig, err := SigningDigest("nexus.v1.DispatchInputResponseV1", wrongTaskRespUnsigned)
	if err != nil {
		t.Fatal(err)
	}
	wrongTaskResp := append(wrongTaskRespUnsigned, wireBytes(8, SignDigest(altKey, wtDig))...)
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", wrongTaskResp); err != nil {
		t.Fatalf("internally consistent cross-scope chunk 0 failed shape validation: %v", err)
	}
	if err := VerifyTicketBoundDispatchProof("trueopen-phase1-vector-1", "nexus.v1.DispatchInputResponseV1", wrongTaskResp, ticketRaw, altOpts); err == nil || !strings.Contains(err.Error(), "task_id differs") {
		t.Fatalf("expected ticket task_id mismatch error, got: %v", err)
	}
	// Wrong order_digest on chunk 0 attestation MUST fail VerifyTicketBoundDispatchProof (with matching receipt digest so it passes ValidateMessage)!
	wrongOrderAtt := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decAtt, 2)),
		wireBytes(3, bytesAt(decAtt, 3)),
		wireBytes(4, bytesAt(decAtt, 4)),
		wireBytes(5, bytesAt(decAtt, 5)),
		wireBytes(6, bytesAt(decAtt, 6)),
		wireBytes(7, bytesAt(decAtt, 7)),
		{0x40, byte(scalarAt(decAtt, 8))},
		wireBytes(9, bytes.Repeat([]byte{0xcc}, 32)),
	}, nil)
	decWrongOrderAtt, err := decode("task.v1.SaltedGenerationParamsAttestationV1", wrongOrderAtt, 1)
	if err != nil {
		t.Fatal(err)
	}
	wrongOrderAttDig := deliveredSaltedParamsAttestationDigest(decWrongOrderAtt)
	wrongOrderRcptUnsigned := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decRcpt, 2)),
		wireBytes(3, bytesAt(decRcpt, 3)),
		wireBytes(4, bytesAt(decRcpt, 4)),
		wireBytes(5, bytesAt(decRcpt, 5)),
		binary.AppendUvarint([]byte{0x30}, scalarAt(decRcpt, 6)),
		wireBytes(7, bytesAt(decRcpt, 7)),
		wireBytes(8, bytesAt(decRcpt, 8)),
		{0x48, 0x01},
		wireBytes(11, wrongOrderAttDig[:]),
	}, nil)
	woRcptDig, err := SigningDigest("task.v1.BuilderInputKeyDeliveryReceiptV1", wrongOrderRcptUnsigned)
	if err != nil {
		t.Fatal(err)
	}
	wrongOrderRcpt := append(wrongOrderRcptUnsigned, wireBytes(10, SignDigest(altKey, woRcptDig))...)
	wrongOrderRespUnsigned := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decResp, 1)),
		wireBytes(2, bytesAt(decResp, 2)),
		wireBytes(3, bytesAt(decResp, 3)),
		binary.AppendUvarint([]byte{0x20}, scalarAt(decResp, 4)),
		wireBytes(5, bytesAt(decResp, 5)),
		{0x30, 0x00, 0x38, 0x01, 0x48, 0x01},
		wireBytes(10, bytesAt(decResp, 10)),
		wireBytes(11, bytesAt(decResp, 11)),
		wireBytes(12, wrongOrderRcpt),
		wireBytes(13, wrongOrderAtt),
	}, nil)
	woRespDig, err := SigningDigest("nexus.v1.DispatchInputResponseV1", wrongOrderRespUnsigned)
	if err != nil {
		t.Fatal(err)
	}
	wrongOrderResp := append(wrongOrderRespUnsigned, wireBytes(8, SignDigest(altKey, woRespDig))...)
	if err := VerifyTicketBoundDispatchProof("trueopen-phase1-vector-1", "nexus.v1.DispatchInputResponseV1", wrongOrderResp, ticketRaw, altOpts); err == nil || !strings.Contains(err.Error(), "order_digest differs") {
		t.Fatalf("expected ticket order_digest mismatch error, got: %v", err)
	}
	// Substituting attestation user_signature (same salted_generation_params_digest) on chunk 0 MUST reject!
	tamperedAttSig := append([]byte(nil), bytesAt(decAtt, 7)...)
	tamperedAttSig[0] ^= 0x01
	subSigAtt := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decAtt, 2)),
		wireBytes(3, bytesAt(decAtt, 3)),
		wireBytes(4, bytesAt(decAtt, 4)),
		wireBytes(5, bytesAt(decAtt, 5)),
		wireBytes(6, bytesAt(decAtt, 6)),
		wireBytes(7, tamperedAttSig),
		{0x40, byte(scalarAt(decAtt, 8))},
		wireBytes(9, bytesAt(decAtt, 9)),
	}, nil)
	subSigResp := bytes.Replace(respEnc, bytesAt(decResp, 13), subSigAtt, 1)
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", subSigResp); err == nil {
		t.Fatal("chunk 0 accepted substituted attestation user_signature with same salted_generation_params_digest")
	}
	// Re-signed later encrypted chunk (chunk_index = 1, key_package_hash present, NO key_package/receipt)
	// with wrong input_hash MUST fail VerifyTicketBoundDispatchProof's ticket input_hash check!
	wrongChunk1Unsigned := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decResp, 1)),
		wireBytes(2, bytesAt(decResp, 2)),
		wireBytes(3, bytes.Repeat([]byte{0xdd}, 32)), // wrong input_hash
		{0x20, 0x08},
		wireBytes(5, []byte("abcd")),
		{0x30, 0x01, 0x38, 0x02, 0x48, 0x01},
		wireBytes(10, bytesAt(decResp, 10)),
	}, nil)
	wc1Dig, err := SigningDigest("nexus.v1.DispatchInputResponseV1", wrongChunk1Unsigned)
	if err != nil {
		t.Fatal(err)
	}
	wrongChunk1 := append(wrongChunk1Unsigned, wireBytes(8, SignDigest(altKey, wc1Dig))...)
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", wrongChunk1); err != nil {
		t.Fatalf("internally consistent chunk 1 failed shape validation: %v", err)
	}
	if err := VerifyTicketBoundDispatchProof("trueopen-phase1-vector-1", "nexus.v1.DispatchInputResponseV1", wrongChunk1, ticketRaw, altOpts); err == nil || !strings.Contains(err.Error(), "input_hash differs") {
		t.Fatalf("expected ticket input_hash mismatch on chunk 1, got: %v", err)
	}
	// Tampering delivery_receipt signature MUST fail VerifyTicketBoundDispatchProof even though outer signature is unchanged!
	badRcpt := append([]byte(nil), bytesAt(decResp, 12)...)
	badRcpt[len(badRcpt)-1] ^= 0x01
	tamperedResp := bytes.Replace(respEnc, bytesAt(decResp, 12), badRcpt, 1)
	if err := VerifyTicketBoundDispatchProof("trueopen-phase1-vector-1", "nexus.v1.DispatchInputResponseV1", tamperedResp, ticketRaw, proofOpts); err == nil {
		t.Fatal("VerifyTicketBoundDispatchProof accepted tampered delivery_receipt signature")
	}

	// DispatchInputResponseV1 carrying key_package on chunk_index > 0 must reject.
	chunk1 := bytes.Join([][]byte{
		wireBytes(1, bytes.Repeat([]byte{0x11}, 32)),
		wireBytes(2, bytes.Repeat([]byte{0x22}, 32)),
		wireBytes(3, bytes.Repeat([]byte{0x33}, 32)),
		{0x20, 0x08},
		wireBytes(5, []byte("abcd")),
		{0x30, 0x01, 0x38, 0x02},
		wireBytes(10, bytes.Repeat([]byte{0xaa}, 32)),
		wireBytes(11, bytesAt(decResp, 11)),
	}, nil)
	if err := ValidateMessage("nexus.v1.DispatchInputResponseV1", chunk1); err == nil {
		t.Fatal("input response accepted key_package on non-zero chunk")
	}

	// InputUnavailableClaimV1 CIPHERTEXT_HASH_MISMATCH missing observed_ciphertext_hash must reject.
	badClaim := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, []byte("trueopen-phase1-vector-1")),
		wireBytes(3, bytes.Repeat([]byte{0x11}, 32)),
		wireBytes(4, bytes.Repeat([]byte{0x22}, 32)),
		wireBytes(5, bytes.Repeat([]byte{0x33}, 32)),
		wireBytes(6, []byte("trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz")),
		{0x38, 0x01, 0x40, 0x02}, // reason = CIPHERTEXT_HASH_MISMATCH without field 12
	}, nil)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", badClaim); err == nil {
		t.Fatal("CIPHERTEXT_HASH_MISMATCH accepted missing observed_ciphertext_hash")
	}

	// InputUnavailableClaimV1 KEY_COMMITMENT_MISMATCH with present-but-empty SharedSecretProofV1 must reject.
	emptyProofClaim := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, []byte("trueopen-phase1-vector-1")),
		wireBytes(3, bytes.Repeat([]byte{0x11}, 32)),
		wireBytes(4, bytes.Repeat([]byte{0x22}, 32)),
		wireBytes(5, bytes.Repeat([]byte{0x33}, 32)),
		wireBytes(6, []byte("trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz")),
		{0x38, 0x01, 0x40, 0x03}, // reason = KEY_COMMITMENT_MISMATCH
		{0x52, 0x00},             // field 10 present but empty SharedSecretProofV1
	}, nil)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", emptyProofClaim); err == nil {
		t.Fatal("KEY_COMMITMENT_MISMATCH accepted present-but-empty SharedSecretProofV1")
	}
	// Reasons 1, 2, 4, and 5 MUST ALL forbid shared_secret_proof (no K_in leak to Builders).
	decClaimBase, err := decode("task.v1.InputUnavailableClaimV1", claimEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	reason1WithProof := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decClaimBase, 2)),
		wireBytes(3, bytesAt(decClaimBase, 3)),
		wireBytes(4, bytesAt(decClaimBase, 4)),
		wireBytes(5, bytesAt(decClaimBase, 5)),
		wireBytes(6, bytesAt(decClaimBase, 6)),
		{0x38, 0x01, 0x40, 0x01},
		wireBytes(10, bytesAt(decClaimBase, 10)),
	}, nil)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", reason1WithProof); err == nil {
		t.Fatal("BAD_KEY_PACKAGE_SIGNATURE accepted shared_secret_proof")
	}
	reason2WithProof := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decClaimBase, 2)),
		wireBytes(3, bytesAt(decClaimBase, 3)),
		wireBytes(4, bytesAt(decClaimBase, 4)),
		wireBytes(5, bytesAt(decClaimBase, 5)),
		wireBytes(6, bytesAt(decClaimBase, 6)),
		{0x38, 0x01, 0x40, 0x02},
		wireBytes(10, bytesAt(decClaimBase, 10)),
		wireBytes(12, bytes.Repeat([]byte{0x44}, 32)),
	}, nil)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", reason2WithProof); err == nil {
		t.Fatal("CIPHERTEXT_HASH_MISMATCH accepted shared_secret_proof")
	}
	reason4WithProof := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decClaimBase, 2)),
		wireBytes(3, bytesAt(decClaimBase, 3)),
		wireBytes(4, bytesAt(decClaimBase, 4)),
		wireBytes(5, bytesAt(decClaimBase, 5)),
		wireBytes(6, bytesAt(decClaimBase, 6)),
		{0x38, 0x01, 0x40, 0x04, 0x48, 0x00},
		wireBytes(10, bytesAt(decClaimBase, 10)),
	}, nil)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", reason4WithProof); err == nil {
		t.Fatal("CIPHERTEXT_AUTH_FAILED accepted shared_secret_proof")
	}
	reason5WithProof := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decClaimBase, 2)),
		wireBytes(3, bytesAt(decClaimBase, 3)),
		wireBytes(4, bytesAt(decClaimBase, 4)),
		wireBytes(5, bytesAt(decClaimBase, 5)),
		wireBytes(6, bytesAt(decClaimBase, 6)),
		{0x38, 0x01, 0x40, 0x05},
		wireBytes(10, bytesAt(decClaimBase, 10)),
		wireBytes(13, bytes.Repeat([]byte{0x55}, 32)),
	}, nil)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", reason5WithProof); err == nil {
		t.Fatal("ENVELOPE_PARAMS_MISMATCH accepted shared_secret_proof")
	}
	reason5NoDigest := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decClaimBase, 2)),
		wireBytes(3, bytesAt(decClaimBase, 3)),
		wireBytes(4, bytesAt(decClaimBase, 4)),
		wireBytes(5, bytesAt(decClaimBase, 5)),
		wireBytes(6, bytesAt(decClaimBase, 6)),
		{0x38, 0x01, 0x40, 0x05},
	}, nil)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", reason5NoDigest); err == nil {
		t.Fatal("ENVELOPE_PARAMS_MISMATCH accepted missing attested_salted_generation_params_digest")
	}
	reason5Valid := append(append([]byte(nil), reason5NoDigest...), wireBytes(13, bytes.Repeat([]byte{0x55}, 32))...)
	if err := ValidateMessage("task.v1.InputUnavailableClaimV1", reason5Valid); err != nil {
		t.Fatalf("valid ENVELOPE_PARAMS_MISMATCH rejected: %v", err)
	}
	// ValidateInputUnavailableSegmentIndex boundary checks (16 -> 1 seg, 65552 -> 1 seg, 65569 -> 2 segs).
	if err := ValidateInputUnavailableSegmentIndex(15, 0); err == nil {
		t.Fatal("ValidateInputUnavailableSegmentIndex accepted input_size_bytes < 16")
	}
	if err := ValidateInputUnavailableSegmentIndex(16, 0); err != nil {
		t.Fatalf("ValidateInputUnavailableSegmentIndex rejected (16, 0): %v", err)
	}
	if err := ValidateInputUnavailableSegmentIndex(16, 1); err == nil {
		t.Fatal("ValidateInputUnavailableSegmentIndex accepted out-of-range (16, 1)")
	}
	if err := ValidateInputUnavailableSegmentIndex(65552, 0); err != nil {
		t.Fatalf("ValidateInputUnavailableSegmentIndex rejected (65552, 0): %v", err)
	}
	if err := ValidateInputUnavailableSegmentIndex(65552, 1); err == nil {
		t.Fatal("ValidateInputUnavailableSegmentIndex accepted out-of-range (65552, 1)")
	}
	if err := ValidateInputUnavailableSegmentIndex(65569, 1); err != nil {
		t.Fatalf("ValidateInputUnavailableSegmentIndex rejected (65569, 1): %v", err)
	}
	if err := ValidateInputUnavailableSegmentIndex(65569, 2); err == nil {
		t.Fatal("ValidateInputUnavailableSegmentIndex accepted out-of-range (65569, 2)")
	}

	// BuilderInputKeyDeliveryReceiptV1 with schema_version != 1 must reject.
	badRcptSchema := append([]byte(nil), bytesAt(decResp, 12)...)
	badRcptSchema[1] = 0x02 // schema_version = 2
	if err := ValidateMessage("task.v1.BuilderInputKeyDeliveryReceiptV1", badRcptSchema); err == nil {
		t.Fatal("BuilderInputKeyDeliveryReceiptV1 accepted schema_version 2")
	}

	// BuilderSyncAttemptV1 with outcome INPUT_UNAVAILABLE (7) missing input_unavailable_claim must reject.
	badSyncAttempt := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x10, 0x01, 0x18, 0x07}, // sent=true, outcome=INPUT_UNAVAILABLE without field 7
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncAttemptV1", badSyncAttempt); err == nil {
		t.Fatal("BuilderSyncAttemptV1 accepted INPUT_UNAVAILABLE without input_unavailable_claim")
	}
	// BuilderSyncAttemptV1 with outcome INPUT_UNAVAILABLE (7) carrying matching claim must accept; carrying claim on non-7 outcome must reject.
	goodSyncAttempt := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x10, 0x01, 0x18, 0x07},
		wireBytes(7, claimEnc),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncAttemptV1", goodSyncAttempt); err != nil {
		t.Fatalf("BuilderSyncAttemptV1 rejected valid INPUT_UNAVAILABLE with matching claim: %v", err)
	}
	badSyncClaimWrongOutcome := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x10, 0x01, 0x18, 0x06}, // NO_KEY_DELIVERED must not carry input_unavailable_claim
		wireBytes(7, claimEnc),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncAttemptV1", badSyncClaimWrongOutcome); err == nil {
		t.Fatal("BuilderSyncAttemptV1 accepted input_unavailable_claim on non-INPUT_UNAVAILABLE outcome")
	}
	// BuilderSyncAttemptV1 with INPUT_UNAVAILABLE carrying forbidden CIPHERTEXT_HASH_MISMATCH must reject!
	badSyncHashMismatch := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x10, 0x01, 0x18, 0x07},
		wireBytes(7, claimHashEnc),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncAttemptV1", badSyncHashMismatch); err == nil {
		t.Fatal("BuilderSyncAttemptV1 accepted CIPHERTEXT_HASH_MISMATCH for INPUT_UNAVAILABLE")
	}

	// Direct negatives for P-256 scalar bounds (0, n, 31-byte, 33-byte) and off-curve DLEQ points.
	decClaim, err := decode("task.v1.InputUnavailableClaimV1", claimEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	decDLEQ, err := decode("task.v1.SharedSecretProofV1", bytesAt(decClaim, 10), 1)
	if err != nil {
		t.Fatal(err)
	}
	orderNBytes := make([]byte, 32)
	p256Order.FillBytes(orderNBytes)
	for _, badScalar := range [][]byte{make([]byte, 32), orderNBytes, make([]byte, 31), append([]byte{0x00}, orderNBytes...)} {
		badProof := bytes.Join([][]byte{
			wireBytes(1, bytesAt(decDLEQ, 1)),
			wireBytes(2, bytesAt(decDLEQ, 2)),
			wireBytes(3, bytesAt(decDLEQ, 3)),
			wireBytes(4, badScalar),
		}, nil)
		if err := ValidateMessage("task.v1.SharedSecretProofV1", badProof); err == nil {
			t.Fatalf("SharedSecretProofV1 accepted invalid scalar of len %d", len(badScalar))
		}
	}
	offCurveDLEQ := bytes.Join([][]byte{
		wireBytes(1, offCurve),
		wireBytes(2, bytesAt(decDLEQ, 2)),
		wireBytes(3, bytesAt(decDLEQ, 3)),
		wireBytes(4, bytesAt(decDLEQ, 4)),
	}, nil)
	if err := ValidateMessage("task.v1.SharedSecretProofV1", offCurveDLEQ); err == nil {
		t.Fatal("SharedSecretProofV1 accepted off-curve dh_point")
	}
	// KeyPackageV1 with s == n in ephemeral_pop_signature must reject.
	decKP, err := decode("task.v1.KeyPackageV1", bytesAt(decResp, 11), 1)
	if err != nil {
		t.Fatal(err)
	}
	badPoP := append(append([]byte(nil), bytesAt(decKP, 5)[:65]...), orderNBytes...)
	badKPScalar := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decKP, 1)),
		wireBytes(2, bytesAt(decKP, 2)),
		wireBytes(3, bytesAt(decKP, 3)),
		wireBytes(4, bytesAt(decKP, 4)),
		wireBytes(5, badPoP),
	}, nil)
	if err := ValidateMessage("task.v1.KeyPackageV1", badKPScalar); err == nil {
		t.Fatal("KeyPackageV1 accepted s == n in ephemeral_pop_signature")
	}

	// VerifierKeyPackageManifestV1 direct negatives: wrong producer/phase pairing & duplicate entry.
	decMan, err := decode("task.v1.VerifierKeyPackageManifestV1", vkpManEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	wrongPhaseMan := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decMan, 2)),
		wireBytes(3, bytesAt(decMan, 3)),
		{0x20, 0x01, 0x28, 0x02}, // WORKER producer
		wireBytes(6, bytesAt(decMan, 6)),
		{0x38, 0x01},
		wireBytes(8, decMan[8][0].bytes),
		wireBytes(9, bytesAt(decMan, 9)),
		{0x50, 0x03}, // phase = VERIFIER_REVEAL incompatible with WORKER producer
	}, nil)
	if err := ValidateMessage("task.v1.VerifierKeyPackageManifestV1", wrongPhaseMan); err == nil {
		t.Fatal("VerifierKeyPackageManifestV1 accepted WORKER producer with VERIFIER_REVEAL phase")
	}
	// Isolated VerifierKeyPackageManifestV1 negative A: duplicate (recipient, usage, kind) with DISTINCT enc!
	decE0, err := decode("task.v1.VerifierKeyPackageEntryV1", decMan[8][0].bytes, 1)
	if err != nil {
		t.Fatal(err)
	}
	decE1, err := decode("task.v1.VerifierKeyPackageEntryV1", decMan[8][1].bytes, 1)
	if err != nil {
		t.Fatal(err)
	}
	dupTupleDistinctEncEntry := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decE0, 1)),
		{0x10, byte(scalarAt(decE0, 2))},
		wireBytes(4, bytesAt(decE1, 4)), // distinct enc from entry 1
	}, nil)
	dupTupleMan := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decMan, 2)),
		wireBytes(3, bytesAt(decMan, 3)),
		{0x20, 0x01, 0x28, 0x02},
		wireBytes(6, bytesAt(decMan, 6)),
		{0x38, 0x01},
		wireBytes(8, decMan[8][0].bytes),
		wireBytes(8, dupTupleDistinctEncEntry),
		wireBytes(9, bytesAt(decMan, 9)),
		{0x50, 0x01},
	}, nil)
	if err := ValidateMessage("task.v1.VerifierKeyPackageManifestV1", dupTupleMan); err == nil || !strings.Contains(err.Error(), "strictly ascending") {
		t.Fatalf("expected strictly ascending uniqueness error, got: %v", err)
	}
	// Isolated VerifierKeyPackageManifestV1 negative B: distinct (recipient, usage, kind) with DUPLICATE enc!
	distinctTupleDupEncEntry := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decE1, 1)),
		{0x10, byte(scalarAt(decE1, 2)), 0x18, byte(scalarAt(decE1, 3))},
		wireBytes(4, bytesAt(decE0, 4)), // duplicate enc from entry 0
	}, nil)
	dupEncMan := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decMan, 2)),
		wireBytes(3, bytesAt(decMan, 3)),
		{0x20, 0x01, 0x28, 0x02},
		wireBytes(6, bytesAt(decMan, 6)),
		{0x38, 0x01},
		wireBytes(8, decMan[8][0].bytes),
		wireBytes(8, distinctTupleDupEncEntry),
		wireBytes(9, bytesAt(decMan, 9)),
		{0x50, 0x01},
	}, nil)
	if err := ValidateMessage("task.v1.VerifierKeyPackageManifestV1", dupEncMan); err == nil || !strings.Contains(err.Error(), "pairwise distinct enc") {
		t.Fatalf("expected pairwise distinct enc error, got: %v", err)
	}
	// Malformed KeyPackageV1 inside a producer-signed VerifierKeyPackageManifestV1:
	// live delivery (ValidateMessage / SigningDigest) MUST reject it, while on-chain
	// complaint authentication (VerifierManifestComplaintSigningDigest) MUST authenticate
	// the producer's signature so MsgSubmitVerifierKeyComplaint can prosecute it!
	malformedKP := bytes.Join([][]byte{
		wireBytes(1, offCurve), // off-curve enc
		wireBytes(2, bytesAt(decKP, 2)),
		wireBytes(3, bytesAt(decKP, 3)),
		wireBytes(4, bytesAt(decKP, 4)),
		wireBytes(5, bytesAt(decKP, 5)),
	}, nil)
	malformedEntry := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decE0, 1)),
		{0x10, byte(scalarAt(decE0, 2))},
		wireBytes(4, malformedKP),
	}, nil)
	malformedManUnsigned := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decMan, 2)),
		wireBytes(3, bytesAt(decMan, 3)),
		{0x20, 0x01, 0x28, 0x02},
		wireBytes(6, bytesAt(decMan, 6)),
		{0x38, 0x01},
		wireBytes(8, malformedEntry),
		{0x50, 0x01},
	}, nil)
	compDig, err := VerifierManifestComplaintSigningDigest(malformedManUnsigned)
	if err != nil {
		t.Fatalf("VerifierManifestComplaintSigningDigest rejected malformed-package manifest: %v", err)
	}
	malformedSig := SignDigest(altKey, compDig)
	malformedManSigned := append(malformedManUnsigned, wireBytes(9, malformedSig)...)
	if err := ValidateMessage("task.v1.VerifierKeyPackageManifestV1", malformedManSigned); err == nil {
		t.Fatal("live ValidateMessage accepted manifest with off-curve KeyPackageV1")
	}
	if _, err := SigningDigest("task.v1.VerifierKeyPackageManifestV1", malformedManSigned); err == nil {
		t.Fatal("live SigningDigest accepted manifest with off-curve KeyPackageV1")
	}
	compDig2, err := VerifierManifestComplaintSigningDigest(malformedManSigned)
	if err != nil || compDig2 != compDig {
		t.Fatalf("complaint digest changed after signature attachment: %v", err)
	}
	if err := VerifyDigestSignature(altKey.PubKey().SerializeCompressed(), compDig2[:], malformedSig); err != nil {
		t.Fatalf("complaint signature verification failed: %v", err)
	}

	// BuilderSyncOutputV1 carrying output_stream_header without output_key_package must reject.
	decSync, err := decode("nexus.v1.SyncRequest", syncEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	decBatch, err := decode("nexus.v1.BuilderSyncBatchV1", bytesAt(decSync, 1), 1)
	if err != nil {
		t.Fatal(err)
	}
	decOut, err := decode("nexus.v1.BuilderSyncOutputV1", bytesAt(decBatch, 10), 2)
	if err != nil {
		t.Fatal(err)
	}
	partialOut := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decOut, 1)),
		wireBytes(2, bytesAt(decOut, 2)),
		wireBytes(3, bytesAt(decOut, 3)),
		wireBytes(4, bytesAt(decOut, 4)),
		wireBytes(6, bytesAt(decOut, 6)),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncOutputV1", partialOut); err == nil {
		t.Fatal("BuilderSyncOutputV1 accepted output_stream_header without output_key_package")
	}

	// OutputStreamHeaderProofV1 must enforce stream_instance == 1 and
	// service_authorization_nonce > 0, and BuilderSyncOutputV1 must enforce
	// task_hash and recipient_pubkey agreement with winner_ticket / key_package.
	decHdr, err := decode("task.v1.OutputStreamHeaderProofV1", bytesAt(decOut, 6), 3)
	if err != nil {
		t.Fatal(err)
	}
	badHdrInstance := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decHdr, 1)),
		wireBytes(2, bytesAt(decHdr, 2)),
		{0x18, 0x02}, // stream_instance = 2
		wireBytes(4, bytesAt(decHdr, 4)),
		wireBytes(5, bytesAt(decHdr, 5)),
		wireBytes(6, bytesAt(decHdr, 6)),
		{0x38, 0x01},
		wireBytes(8, bytesAt(decHdr, 8)),
	}, nil)
	if err := ValidateMessage("task.v1.OutputStreamHeaderProofV1", badHdrInstance); err == nil {
		t.Fatal("OutputStreamHeaderProofV1 accepted stream_instance != 1")
	}
	badHdrZeroNonce := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decHdr, 1)),
		wireBytes(2, bytesAt(decHdr, 2)),
		{0x18, 0x01},
		wireBytes(4, bytesAt(decHdr, 4)),
		wireBytes(5, bytesAt(decHdr, 5)),
		wireBytes(6, bytesAt(decHdr, 6)),
		wireBytes(8, bytesAt(decHdr, 8)),
	}, nil)
	if err := ValidateMessage("task.v1.OutputStreamHeaderProofV1", badHdrZeroNonce); err == nil {
		t.Fatal("OutputStreamHeaderProofV1 accepted zero service_authorization_nonce")
	}
	wrongTaskHash := append([]byte(nil), bytesAt(decHdr, 1)...)
	wrongTaskHash[0] ^= 0xff
	hdrWrongTaskHash := bytes.Join([][]byte{
		wireBytes(1, wrongTaskHash),
		wireBytes(2, bytesAt(decHdr, 2)),
		{0x18, 0x01},
		wireBytes(4, bytesAt(decHdr, 4)),
		wireBytes(5, bytesAt(decHdr, 5)),
		wireBytes(6, bytesAt(decHdr, 6)),
		{0x38, 0x01},
		wireBytes(8, bytesAt(decHdr, 8)),
	}, nil)
	outWrongTaskHash := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decOut, 1)),
		wireBytes(2, bytesAt(decOut, 2)),
		wireBytes(3, bytesAt(decOut, 3)),
		wireBytes(4, bytesAt(decOut, 4)),
		wireBytes(6, hdrWrongTaskHash),
		wireBytes(7, bytesAt(decOut, 7)),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncOutputV1", outWrongTaskHash); err == nil {
		t.Fatal("BuilderSyncOutputV1 accepted output_stream_header with mismatched task_hash")
	}
	decOutKP, err := decode("task.v1.KeyPackageV1", bytesAt(decOut, 7), 3)
	if err != nil {
		t.Fatal(err)
	}
	// Swap recipient_pubkey to the package's own valid on-curve enc point so
	// both points stay on-curve P-256 while differing from hdr.user_recipient_pubkey.
	kpAltRecip := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decOutKP, 1)),
		wireBytes(2, bytesAt(decOutKP, 2)),
		wireBytes(3, bytesAt(decOutKP, 1)),
		wireBytes(4, bytesAt(decOutKP, 4)),
		wireBytes(5, bytesAt(decOutKP, 5)),
	}, nil)
	kpAltDec, err := decode("task.v1.KeyPackageV1", kpAltRecip, 3)
	if err != nil {
		t.Fatal(err)
	}
	kpAltHash := keyPackageHashFromDecoded(kpAltDec)
	hdrMismatchRecip := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decHdr, 1)),
		wireBytes(2, bytesAt(decHdr, 2)),
		{0x18, 0x01},
		wireBytes(4, bytesAt(decHdr, 4)),
		wireBytes(5, bytesAt(decHdr, 5)),
		wireBytes(6, kpAltHash[:]),
		{0x38, 0x01},
		wireBytes(8, bytesAt(decHdr, 8)),
	}, nil)
	outMismatchRecip := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decOut, 1)),
		wireBytes(2, bytesAt(decOut, 2)),
		wireBytes(3, bytesAt(decOut, 3)),
		wireBytes(4, bytesAt(decOut, 4)),
		wireBytes(6, hdrMismatchRecip),
		wireBytes(7, kpAltRecip),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncOutputV1", outMismatchRecip); err == nil {
		t.Fatal("BuilderSyncOutputV1 accepted output_key_package with recipient_pubkey differing from stream header")
	}

	// BuilderSyncBatchV1 carrying conflicting attempt outcomes OR conflicting INPUT_UNAVAILABLE
	// claim digests for the same ticket MUST reject (H4 sync conflict rejection).
	attUnavail1 := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x18, 0x07}, // INPUT_UNAVAILABLE
		wireBytes(7, claimEnc),
	}, nil)
	decSyncClaim, err := decode("task.v1.InputUnavailableClaimV1", claimEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	altClaimUnsigned := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decSyncClaim, 2)),
		wireBytes(3, bytesAt(decSyncClaim, 3)),
		wireBytes(4, bytesAt(decSyncClaim, 4)),
		wireBytes(5, bytesAt(decSyncClaim, 5)),
		wireBytes(6, bytesAt(decSyncClaim, 6)),
		{0x38, 0x01},
		{0x40, 0x04}, // CIPHERTEXT_AUTH_FAILED (no shared_secret_proof; distinct from KEY_COMMITMENT_MISMATCH)
		{0x48, 0x00},
	}, nil)
	altClaimDig, err := SigningDigest("task.v1.InputUnavailableClaimV1", altClaimUnsigned)
	if err != nil {
		t.Fatal(err)
	}
	altClaim := append(altClaimUnsigned, wireBytes(11, SignDigest(altKey, altClaimDig))...)
	attUnavail2 := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x18, 0x07},
		wireBytes(7, altClaim),
	}, nil)
	conflictClaimBatch := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decBatch, 2)),
		wireBytes(3, bytesAt(decBatch, 3)),
		wireBytes(4, bytesAt(decBatch, 4)),
		wireBytes(5, bytesAt(decBatch, 5)),
		{0x30, byte(scalarAt(decBatch, 6))},
		wireBytes(7, bytesAt(decBatch, 7)),
		wireBytes(8, bytesAt(decBatch, 8)),
		wireBytes(9, append([]byte{0x08, 0x01}, wireBytes(4, attUnavail1)...)),
		wireBytes(9, append([]byte{0x08, 0x02}, wireBytes(4, attUnavail2)...)),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncBatchV1", conflictClaimBatch); err == nil || !strings.Contains(err.Error(), "conflicting INPUT_UNAVAILABLE claim digests") {
		t.Fatalf("expected conflicting INPUT_UNAVAILABLE claim digests error, got: %v", err)
	}
	attTimeout := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x18, 0x03}, // TIMEOUT
	}, nil)
	conflictOutcomeBatch := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decBatch, 2)),
		wireBytes(3, bytesAt(decBatch, 3)),
		wireBytes(4, bytesAt(decBatch, 4)),
		wireBytes(5, bytesAt(decBatch, 5)),
		{0x30, byte(scalarAt(decBatch, 6))},
		wireBytes(7, bytesAt(decBatch, 7)),
		wireBytes(8, bytesAt(decBatch, 8)),
		wireBytes(9, append([]byte{0x08, 0x01}, wireBytes(4, attUnavail1)...)),
		wireBytes(9, append([]byte{0x08, 0x02}, wireBytes(4, attTimeout)...)),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncBatchV1", conflictOutcomeBatch); err == nil || !strings.Contains(err.Error(), "conflicting sync attempt outcomes") {
		t.Fatalf("expected conflicting sync attempt outcomes error, got: %v", err)
	}
	// Positive: encrypted provisional DispatchAcceptV1 synced with outcome = UNSPECIFIED (0)
	// transitioning to INPUT_UNAVAILABLE (7) or NO_KEY_DELIVERED (6) MUST be accepted!
	recTicketDig, err := SigningDigest("task.v1.DispatchTicketV1", ticketRaw)
	if err != nil {
		t.Fatal(err)
	}
	acceptStub := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decTicket, 2)),
		wireBytes(3, bytesAt(decTicket, 3)),
		wireBytes(4, bytesAt(decTicket, 4)),
		wireBytes(5, recTicketDig[:]),
		wireBytes(6, bytesAt(decTicket, 18)),
		{0x38, 0x01},
		wireBytes(8, bytes.Repeat([]byte{0x77}, 64)),
	}, nil)
	attProvisional := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x10, 0x01}, // sent = true, outcome = UNSPECIFIED (0)
		wireBytes(6, acceptStub),
	}, nil)
	attNoKey := bytes.Join([][]byte{
		wireBytes(1, ticketRaw),
		{0x10, 0x01, 0x18, 0x06}, // NO_KEY_DELIVERED
	}, nil)
	for name, finalAtt := range map[string][]byte{
		"provisional_to_input_unavailable": attUnavail1,
		"provisional_to_no_key_delivered":  attNoKey,
	} {
		provisionalBatch := bytes.Join([][]byte{
			{0x08, 0x01},
			wireBytes(2, bytesAt(decBatch, 2)),
			wireBytes(3, bytesAt(decBatch, 3)),
			wireBytes(4, bytesAt(decBatch, 4)),
			wireBytes(5, bytesAt(decBatch, 5)),
			{0x30, byte(scalarAt(decBatch, 6))},
			wireBytes(7, bytesAt(decBatch, 7)),
			wireBytes(8, bytesAt(decBatch, 8)),
			wireBytes(9, append([]byte{0x08, 0x01}, wireBytes(4, attProvisional)...)),
			wireBytes(9, append([]byte{0x08, 0x02}, wireBytes(4, finalAtt)...)),
		}, nil)
		if err := ValidateMessage("nexus.v1.BuilderSyncBatchV1", provisionalBatch); err != nil {
			t.Fatalf("%s rejected valid provisional accept transition: %v", name, err)
		}
	}

	// Record-only conflicting record.rounds (zero standalone BuilderSyncAttemptV1 items) MUST reject!
	recAtt1 := bytes.Join([][]byte{
		wireBytes(1, recTicketDig[:]),
		{0x10, 0x00},
		wireBytes(3, bytesAt(decTicket, 18)),
		{0x20, 0x07}, // INPUT_UNAVAILABLE
		wireBytes(5, bytes.Repeat([]byte{0x11}, 32)),
	}, nil)
	recAtt2 := bytes.Join([][]byte{
		wireBytes(1, recTicketDig[:]),
		{0x10, 0x00},
		wireBytes(3, bytesAt(decTicket, 18)),
		{0x20, 0x07}, // INPUT_UNAVAILABLE with conflicting claim digest!
		wireBytes(5, bytes.Repeat([]byte{0x22}, 32)),
	}, nil)
	recRound := bytes.Join([][]byte{
		{0x08, 0x00},
		wireBytes(2, bytesAt(decTicket, 15)),
		wireBytes(3, bytesAt(decTicket, 14)),
		wireBytes(4, recAtt1),
		wireBytes(4, recAtt2),
	}, nil)
	recConflict := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decTicket, 2)),
		wireBytes(3, bytesAt(decTicket, 3)),
		wireBytes(4, bytesAt(decTicket, 4)),
		wireBytes(5, bytesAt(decTicket, 5)),
		{0x30, byte(scalarAt(decTicket, 6))},
		wireBytes(7, bytesAt(decTicket, 7)),
		{0x40, byte(scalarAt(decTicket, 8))},
		wireBytes(9, bytesAt(decTicket, 9)),
		{0x50, byte(scalarAt(decTicket, 10))},
		wireBytes(11, bytesAt(decTicket, 11)),
		wireBytes(12, bytesAt(decTicket, 12)),
		{0x68, byte(scalarAt(decTicket, 13))},
		wireBytes(18, recRound),
		wireBytes(19, recTicketDig[:]),
		wireBytes(20, bytes.Repeat([]byte{0x99}, 64)),
		{0xb0, 0x01, 0x01},
	}, nil)
	recOnlyBatch := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decBatch, 2)),
		wireBytes(3, bytesAt(decBatch, 3)),
		wireBytes(4, bytesAt(decBatch, 4)),
		wireBytes(5, bytesAt(decBatch, 5)),
		{0x30, byte(scalarAt(decBatch, 6))},
		wireBytes(7, bytesAt(decBatch, 7)),
		wireBytes(8, bytesAt(decBatch, 8)),
		wireBytes(9, append([]byte{0x08, 0x01}, wireBytes(5, wireBytes(1, recConflict))...)),
	}, nil)
	if err := ValidateMessage("nexus.v1.BuilderSyncBatchV1", recOnlyBatch); err == nil || !strings.Contains(err.Error(), "conflicting recorded INPUT_UNAVAILABLE claim digests") {
		t.Fatalf("expected conflicting recorded INPUT_UNAVAILABLE claim digests error, got: %v", err)
	}

	// VerifyDispatchProof MUST authenticate ALL 6 new signed encryption/dispatch messages!
	for _, tc := range []struct {
		name    string
		msgName string
	}{
		{"input_ready_ack_v1", "task.v1.InputReadyAckV1"},
		{"input_unavailable_claim_v1", "task.v1.InputUnavailableClaimV1"},
		{"builder_input_key_delivery_receipt_v1", "task.v1.BuilderInputKeyDeliveryReceiptV1"},
		{"verifier_key_package_manifest_v1", "task.v1.VerifierKeyPackageManifestV1"},
		{"builder_key_package_receipt_v1", "task.v1.BuilderKeyPackageReceiptV1"},
		{"dispatch_offer_notice_v1", "nexus.v1.DispatchOfferNoticeV1"},
	} {
		v := publishedByName(t, tc.name)
		opts := ProofKeyOptions{LookupProofKey: func(ServiceProofSigner) (ProofKeyBinding, error) {
			return ProofKeyBinding{PublicKey: hexBytes(t, v.PublicKey), ServiceAuthorizationNonce: 1, Status: ProofKeyActive}, nil
		}}
		if err := VerifyDispatchProof("trueopen-phase1-vector-1", tc.msgName, hexBytes(t, v.Protobuf), opts); err != nil {
			t.Fatalf("VerifyDispatchProof failed for %s (%s): %v", tc.name, tc.msgName, err)
		}
	}

	// ProofKeyOptions.RequireEncryptedInput MUST reject a later chunk (chunk_index = 1) that omits field 10!
	strippedChunk1Unsigned := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decResp, 1)),
		wireBytes(2, bytesAt(decResp, 2)),
		wireBytes(3, bytes.Repeat([]byte{0xdd}, 32)),
		{0x20, 0x08},
		wireBytes(5, []byte("abcd")),
		{0x30, 0x01, 0x38, 0x02, 0x48, 0x01},
	}, nil)
	sc1Dig, err := SigningDigest("nexus.v1.DispatchInputResponseV1", strippedChunk1Unsigned)
	if err != nil {
		t.Fatal(err)
	}
	strippedChunk1 := append(strippedChunk1Unsigned, wireBytes(8, SignDigest(altKey, sc1Dig))...)
	encReqOpts := altOpts
	encReqOpts.RequireEncryptedInput = true
	if err := VerifyTicketBoundDispatchProof("trueopen-phase1-vector-1", "nexus.v1.DispatchInputResponseV1", strippedChunk1, ticketRaw, encReqOpts); err == nil || !strings.Contains(err.Error(), "requires key_package_hash on every chunk") {
		t.Fatalf("RequireEncryptedInput failed to reject chunk 1 without field 10: %v", err)
	}

	// Complaint authentication MUST also accept a malformed context_digest width (16B) inside
	// a producer-signed VerifierKeyPackageManifestV1 while live ValidateMessage/SigningDigest reject it!
	badCtxKP := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decKP, 1)),
		wireBytes(2, bytesAt(decKP, 2)),
		wireBytes(3, bytesAt(decKP, 3)),
		wireBytes(4, bytes.Repeat([]byte{0xab}, 16)), // malformed 16-byte context_digest
		wireBytes(5, bytesAt(decKP, 5)),
	}, nil)
	badCtxEntry := bytes.Join([][]byte{
		wireBytes(1, bytesAt(decE0, 1)),
		{0x10, byte(scalarAt(decE0, 2))},
		wireBytes(4, badCtxKP),
	}, nil)
	badCtxManUnsigned := bytes.Join([][]byte{
		{0x08, 0x01},
		wireBytes(2, bytesAt(decMan, 2)),
		wireBytes(3, bytesAt(decMan, 3)),
		{0x20, 0x01, 0x28, 0x02},
		wireBytes(6, bytesAt(decMan, 6)),
		{0x38, 0x01},
		wireBytes(8, badCtxEntry),
		{0x50, 0x01},
	}, nil)
	badCtxDig, err := VerifierManifestComplaintSigningDigest(badCtxManUnsigned)
	if err != nil {
		t.Fatalf("VerifierManifestComplaintSigningDigest rejected malformed context_digest width: %v", err)
	}
	badCtxSig := SignDigest(altKey, badCtxDig)
	badCtxManSigned := append(badCtxManUnsigned, wireBytes(9, badCtxSig)...)
	if err := ValidateMessage("task.v1.VerifierKeyPackageManifestV1", badCtxManSigned); err == nil {
		t.Fatal("live ValidateMessage accepted manifest with 16-byte context_digest")
	}
	if _, err := SigningDigest("task.v1.VerifierKeyPackageManifestV1", badCtxManSigned); err == nil {
		t.Fatal("live SigningDigest accepted manifest with 16-byte context_digest")
	}
	badCtxDig2, err := VerifierManifestComplaintSigningDigest(badCtxManSigned)
	if err != nil || badCtxDig2 != badCtxDig {
		t.Fatalf("complaint digest mismatch on malformed context_digest: %v", err)
	}
	if err := VerifyDigestSignature(altKey.PubKey().SerializeCompressed(), badCtxDig2[:], badCtxSig); err != nil {
		t.Fatalf("complaint signature verification failed on malformed context_digest: %v", err)
	}
}
