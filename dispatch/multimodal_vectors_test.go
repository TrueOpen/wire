package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/chacha20poly1305"
)

func derivePublicTestSeedKey(seedUTF8 string) *secp256k1.PrivateKey {
	sum := sha256.Sum256([]byte(seedUTF8))
	return secp256k1.PrivKeyFromBytes(sum[:])
}

type multimodalGoldenVectorsV1 struct {
	Schema              string                      `json:"schema"`
	SpecDoc             string                      `json:"spec_doc"`
	Note                string                      `json:"note"`
	TVP2Alg1            tvp2Alg1VectorV1            `json:"tvp2_alg1"`
	TVP2Alg2            tvp2Alg2VectorV1            `json:"tvp2_alg2"`
	CASAuthV2           casAuthV2VectorV1           `json:"cas_auth_v2"`
	KCAEADv2            kcAEADV2VectorV1            `json:"kc_aead_v2"`
	DLEQFaultV2         dleqFaultV2VectorV1         `json:"dleq_fault_v2"`
	EpochAuditSeed      epochAuditSeedVectorV1      `json:"epoch_audit_seed"`
	DrawJointFiveParty  drawJointFivePartyVectorV1  `json:"draw_joint_five_party"`
	IVC4Merkle          ivc4MerkleVectorV1          `json:"ivc4_merkle"`
	ASR1Merkle          asr1MerkleVectorV1          `json:"asr1_merkle"`
}

type tvp2Alg1VectorV1 struct {
	EphemSeedUTF8        string `json:"ephem_seed_utf8"`
	RecipientSeedUTF8    string `json:"recipient_seed_utf8"`
	Kind                 string `json:"kind"`
	PlaintextUTF8        string `json:"plaintext_utf8"`
	PlaintextSHA256Hex   string `json:"plaintext_sha256_hex"`
	EphemPubkeyHex       string `json:"ephem_pubkey_hex"`
	RecipientPubkeyHex   string `json:"recipient_pubkey_hex"`
	SharedX32Hex         string `json:"shared_x32_hex"`
	SaltHex              string `json:"salt_hex"`
	HKDFKeyHex           string `json:"hkdf_key_hex"`
	NonceHex             string `json:"nonce_hex"`
	AADHex               string `json:"aad_hex"`
	CiphertextWithTagHex string `json:"ciphertext_with_tag_hex"`
	EnvelopeHex          string `json:"envelope_hex"`
}

type tvp2Alg2VectorV1 struct {
	EphemSeedUTF8      string `json:"ephem_seed_utf8"`
	RecipientSeedUTF8  string `json:"recipient_seed_utf8"`
	Kind               string `json:"kind"`
	ChunkBytes         int    `json:"chunk_bytes"`
	PlaintextUTF8      string `json:"plaintext_utf8"`
	PlaintextSHA256Hex string `json:"plaintext_sha256_hex"`
	EphemPubkeyHex     string `json:"ephem_pubkey_hex"`
	RecipientPubkeyHex string `json:"recipient_pubkey_hex"`
	BaseNonceHex       string `json:"base_nonce_hex"`
	Chunk0NonceHex     string `json:"chunk0_nonce_hex"`
	Chunk0AADHex       string `json:"chunk0_aad_hex"`
	Chunk1NonceHex     string `json:"chunk1_nonce_hex"`
	Chunk1AADHex       string `json:"chunk1_aad_hex"`
	EnvelopeHex        string `json:"envelope_hex"`
}

type casAuthV2VectorV1 struct {
	Domain               string `json:"domain"`
	SignerSeedUTF8       string `json:"signer_seed_utf8"`
	SignerPubkeyHex      string `json:"signer_pubkey_hex"`
	ChainID              string `json:"chain_id"`
	TargetHost           string `json:"target_host"`
	Method               string `json:"method"`
	Path                 string `json:"path"`
	Kind                 string `json:"kind"`
	ObjectPlainSHA256Hex string `json:"object_plain_sha256_hex"`
	TaskIDHex            string `json:"task_id_hex"`
	Role                 string `json:"role"`
	RecipientPubkeyHex   string `json:"recipient_pubkey_hex"`
	UnixSec              uint64 `json:"unix_sec"`
	PreimageHex          string `json:"preimage_hex"`
	DigestHex            string `json:"digest_hex"`
	SignatureHex         string `json:"signature_hex"`
}

type kcAEADV2VectorV1 struct {
	KeyDomain        string `json:"key_domain"`
	NonceDomain      string `json:"nonce_domain"`
	ADDomain         string `json:"ad_domain"`
	TagDomain        string `json:"tag_domain"`
	CEKSeedUTF8      string `json:"cek_seed_utf8"`
	CEKHex           string `json:"cek_hex"`
	SegmentDigestHex string `json:"segment_digest_hex"`
	PlaintextUTF8    string `json:"plaintext_utf8"`
	PlaintextHex     string `json:"plaintext_hex"`
	AEADKeyHex       string `json:"aead_key_hex"`
	NonceHex         string `json:"nonce_hex"`
	ADHex            string `json:"ad_hex"`
	CiphertextHex    string `json:"ciphertext_hex"`
	KCTagHex         string `json:"kc_tag_hex"`
}

type dleqFaultV2VectorV1 struct {
	Domain                   string   `json:"domain"`
	PartySeedsUTF8           []string `json:"party_seeds_utf8"`
	PartyIndex               int      `json:"party_index"`
	CEKSeedUTF8              string   `json:"cek_seed_utf8"`
	SegmentDigestHex         string   `json:"segment_digest_hex"`
	PlaintextUTF8            string   `json:"plaintext_utf8"`
	RecipientPubkeyHex       string   `json:"recipient_pubkey_hex"`
	EphemeralPubkeyHex       string   `json:"ephemeral_pubkey_hex"`
	CorruptedWrappedCEKHex   string   `json:"corrupted_wrapped_cek_hex"`
	CiphertextHex            string   `json:"ciphertext_hex"`
	CiphertextSHA256Hex      string   `json:"ciphertext_sha256_hex"`
	KCTagHex                 string   `json:"kc_tag_hex"`
	SharedPointCompressedHex string   `json:"shared_point_compressed_hex"`
	ChallengeScalarHex       string   `json:"challenge_scalar_hex"`
	ResponseScalarHex        string   `json:"response_scalar_hex"`
	ProofHex                 string   `json:"proof_hex"`
}

type epochAuditSeedVectorV1 struct {
	Domain              string   `json:"domain"`
	ChainID             string   `json:"chain_id"`
	Epoch               uint64   `json:"epoch"`
	VoucherCommitHeight uint64   `json:"voucher_commit_height"`
	BeaconHeight        uint64   `json:"beacon_height"`
	RawBeaconHex        string   `json:"raw_beacon_hex"`
	EpochMSTRootHashHex string   `json:"epoch_mst_root_hash_hex"`
	Epoch0SeedHex       string   `json:"epoch0_seed_hex"`
	EpochSeedHex        string   `json:"epoch_seed_hex"`
	TotalWorkTokens     uint64   `json:"total_work_tokens"`
	SampleCount         int      `json:"sample_count"`
	RateBps             uint32   `json:"rate_bps"`
	VerifiedOffsets     []uint64 `json:"verified_offsets"`
}

type weightedPoolEntryV1 struct {
	Slot   uint32 `json:"slot"`
	Weight uint64 `json:"weight"`
}

type drawJointFivePartyVectorV1 struct {
	Domain          string                `json:"domain"`
	ChainID         string                `json:"chain_id"`
	BeaconHPlus2Hex string                `json:"beacon_h_plus_2_hex"`
	SegmentDigestHex string               `json:"segment_digest_hex"`
	WorkerSlot      uint32                `json:"worker_slot"`
	ProverPool      []weightedPoolEntryV1 `json:"prover_pool"`
	VerifierPool    []weightedPoolEntryV1 `json:"verifier_pool"`
	PrimaryProver   uint32                `json:"primary_prover"`
	BackupProver    uint32                `json:"backup_prover"`
	Verifiers       [3]uint32             `json:"verifiers"`
}

type ivc4MerkleVectorV1 struct {
	TreePrefixHex     string   `json:"tree_prefix_hex"`
	RequestID         string   `json:"request_id"`
	Steps             uint64   `json:"steps"`
	CallsPerStep      uint64   `json:"calls_per_step"`
	Frames            uint64   `json:"frames"`
	BLat              uint64   `json:"b_lat"`
	NumChunks         uint64   `json:"num_chunks"`
	LeafCount         uint64   `json:"leaf_count"`
	FileLeafIndex     uint64   `json:"file_leaf_index"`
	FileUTF8          string   `json:"file_utf8"`
	FileSHA256Hex     string   `json:"file_sha256_hex"`
	LeavesHex         []string `json:"leaves_hex"`
	FileLeafHashHex   string   `json:"file_leaf_hash_hex"`
	OutputFilePathHex []string `json:"output_file_path_hex"`
	AnchorRootHex     string   `json:"anchor_root_hex"`
}

type asr1MerkleVectorV1 struct {
	TreePrefixHex      string   `json:"tree_prefix_hex"`
	RequestID          string   `json:"request_id"`
	Chunks             uint64   `json:"chunks"`
	LeafCount          uint64   `json:"leaf_count"`
	FileLeafIndex      uint64   `json:"file_leaf_index"`
	TranscriptJSONUTF8 string   `json:"transcript_json_utf8"`
	FileSHA256Hex      string   `json:"file_sha256_hex"`
	LeavesHex          []string `json:"leaves_hex"`
	FileLeafHashHex    string   `json:"file_leaf_hash_hex"`
	OutputFilePathHex  []string `json:"output_file_path_hex"`
	AnchorRootHex      string   `json:"anchor_root_hex"`
}

func buildExpectedMultimodalGoldenVectorsV1(t *testing.T) multimodalGoldenVectorsV1 {
	t.Helper()

	// 1. TVP2 alg=0x01 deterministic vector
	ephemSeed1 := "trueopen-vector-seed-1-tvp2-ephem"
	recipSeed1 := "trueopen-vector-seed-1-tvp2-recipient"
	ephemPriv1 := derivePublicTestSeedKey(ephemSeed1)
	recipPriv1 := derivePublicTestSeedKey(recipSeed1)
	ephemPub1 := ephemPriv1.PubKey().SerializeCompressed()
	recipPub1 := recipPriv1.PubKey().SerializeCompressed()

	voicePlain := `{"mode":"xvec","spk_emb":"AAAAAP8/AADAPwAA"}`
	voiceSHA := sha256.Sum256([]byte(voicePlain))
	nonceHash1 := sha256.Sum256([]byte("trueopen-vector-seed-1-tvp2-nonce"))
	var nonce1 [12]byte
	copy(nonce1[:], nonceHash1[:12])

	sharedX32, err := ComputeTVP2ECDHSharedX32(ephemPriv1, recipPub1)
	if err != nil {
		t.Fatal(err)
	}
	hkdfKey1, salt1, err := DeriveTVP2SharedKey(sharedX32, "voice", voiceSHA, ephemPub1, recipPub1)
	if err != nil {
		t.Fatal(err)
	}
	aad1 := CanonicalTVP2AAD("voice", voiceSHA, ephemPub1, recipPub1)
	env1, _, err := SealTVP2EnvelopeWithEphemeral(ephemPriv1, nonce1, recipPub1, "voice", []byte(voicePlain))
	if err != nil {
		t.Fatal(err)
	}
	ctWithTag1 := env1[TVP2HeaderBytes:]

	// 2. TVP2 alg=0x02 streaming 2-chunk deterministic vector (chunkBytes=32)
	loraPlain := "TRUEOPEN-TVP2-CHUNK0-32-BYTES!!|CHUNK1-DISTINCT-LEAD-BYTE-TAIL"
	loraSHA := sha256.Sum256([]byte(loraPlain))
	nonceHash2 := sha256.Sum256([]byte("trueopen-vector-seed-2-tvp2-stream-nonce"))
	var baseNonce2 [12]byte
	copy(baseNonce2[:], nonceHash2[:12])
	var streamBuf bytes.Buffer
	if err := SealTVP2StreamWithEphemeral(&streamBuf, bytes.NewReader([]byte(loraPlain)), ephemPriv1, baseNonce2, recipPub1, "lora", loraSHA, 32); err != nil {
		t.Fatal(err)
	}
	baseAAD2 := CanonicalTVP2AAD("lora", loraSHA, ephemPub1, recipPub1)
	c0Nonce := DeriveTVP2ChunkNonce(baseNonce2, 0, false)
	c0AAD := DeriveTVP2ChunkAAD(baseAAD2, 0, false)
	c1Nonce := DeriveTVP2ChunkNonce(baseNonce2, 1, true)
	c1AAD := DeriveTVP2ChunkAAD(baseAAD2, 1, true)

	// 3. CASAuthV2 deterministic vector
	casSignerSeed := "trueopen-vector-seed-2-cas-auth-v2-signer"
	casPriv := derivePublicTestSeedKey(casSignerSeed)
	casPub := casPriv.PubKey().SerializeCompressed()
	casChainID := "trueopen-devnet-1"
	casTargetHost := "nexus-01.trueopen.network:8443"
	casMethod := "GET"
	casPath := "/v1/cas/voice/" + hex.EncodeToString(voiceSHA[:])
	casTaskID := sha256.Sum256([]byte("trueopen-vector-cas-task-1"))
	casUnixSec := uint64(1_796_900_123)
	casPreimage := FieldFrame(
		[]byte(DomainCASParticipantAuthV2),
		[]byte(casChainID),
		[]byte(casTargetHost),
		[]byte(casMethod),
		[]byte(casPath),
		[]byte("voice"),
		voiceSHA[:],
		casTaskID[:],
		[]byte(CASRoleWinnerWorker),
		casPub,
		Uint64(casUnixSec),
	)
	casDigest := CASParticipantAuthV2Digest(casChainID, casTargetHost, casMethod, casPath, "voice", voiceSHA, casTaskID, CASRoleWinnerWorker, casPub, casUnixSec)
	casSig, err := SignCASParticipantAuthV2(casPriv, casChainID, casTargetHost, casMethod, casPath, "voice", voiceSHA, casTaskID, CASRoleWinnerWorker, casPub, casUnixSec)
	if err != nil {
		t.Fatal(err)
	}

	// 4. KC-AEAD V2 deterministic vector
	cekSeed := "trueopen-vector-seed-3-kc-cek"
	cek := sha256.Sum256([]byte(cekSeed))
	segDigest := sha256.Sum256([]byte("trueopen-vector-segment-digest-1"))
	kcPlain := "SLPOPN-V2-BOUNDARY-CAPSULE-SEGMENT-0"
	kcKeyInfo := append([]byte(DomainKCAEADKeyV2), segDigest[:]...)
	kcKey, err := deriveHKDFBytes(cek[:], kcKeyInfo, chacha20poly1305.KeySize)
	if err != nil {
		t.Fatal(err)
	}
	kcNonceInfo := append([]byte(DomainKCAEADNonceV2), segDigest[:]...)
	kcNonce, err := deriveHKDFBytes(cek[:], kcNonceInfo, chacha20poly1305.NonceSize)
	if err != nil {
		t.Fatal(err)
	}
	kcAD := append([]byte(DomainKeyCommittingAD), segDigest[:]...)
	kcCiphertext, err := EncryptSegmentOpeningKCAEAD(cek, segDigest, []byte(kcPlain))
	if err != nil {
		t.Fatal(err)
	}
	kcTag := ComputeKeyCommittingTag(cek, kcCiphertext)

	// 5. DLEQ Fault V2 deterministic vector
	partySeeds := []string{
		"trueopen-vector-seed-4-party-0-p1",
		"trueopen-vector-seed-4-party-1-p2",
		"trueopen-vector-seed-4-party-2-v1",
		"trueopen-vector-seed-4-party-3-v2",
		"trueopen-vector-seed-4-party-4-v3",
	}
	var partyPrivs [FivePartyCount]*secp256k1.PrivateKey
	var partyPubs [FivePartyCount][]byte
	for i := 0; i < FivePartyCount; i++ {
		partyPrivs[i] = derivePublicTestSeedKey(partySeeds[i])
		partyPubs[i] = partyPrivs[i].PubKey().SerializeCompressed()
	}
	kcEnv, err := SealKeyCommittingOpening(cek, segDigest, partyPubs, []byte(kcPlain))
	if err != nil {
		t.Fatal(err)
	}
	faultEnv := kcEnv
	faultEnv.Recipients[PartyIndexPrimaryProv].WrappedCEK[0] ^= 0xff
	dleqProof, err := ProveDLEQDecryptionFault(faultEnv, PartyIndexPrimaryProv, partyPrivs[PartyIndexPrimaryProv])
	if err != nil {
		t.Fatal(err)
	}
	var sharedComp [33]byte
	if (dleqProof[32] & 0x80) != 0 {
		sharedComp[0] = 0x03
	} else {
		sharedComp[0] = 0x02
	}
	copy(sharedComp[1:33], dleqProof[0:32])
	var chalScalarBytes [32]byte
	copy(chalScalarBytes[:], dleqProof[32:64])
	chalScalarBytes[0] &= 0x7f

	// 6. EpochAuditSeed & DrawVerifiedEpochStratifiedWorkOffsets
	rawBeacon := sha256.Sum256([]byte("trueopen-vector-proposer-vrf-h502"))
	mstRootHash := sha256.Sum256([]byte("trueopen-vector-epoch-mst-root-h500"))
	epoch0Seed, err := DeriveEpochAuditSeed("trueopen-devnet-1", 0, 500, 502, rawBeacon, mstRootHash, true)
	if err != nil {
		t.Fatal(err)
	}
	epoch12Seed, err := DeriveEpochAuditSeed("trueopen-devnet-1", 12, 500, 502, rawBeacon, mstRootHash, true)
	if err != nil {
		t.Fatal(err)
	}
	verifiedOffsets, err := DrawVerifiedEpochStratifiedWorkOffsets("trueopen-devnet-1", 500, 502, rawBeacon, mstRootHash, 16_384, 3, 10_000)
	if err != nil {
		t.Fatal(err)
	}

	// 7. DrawJointFiveParty (with overlapping pool to pin prover/verifier disjointness)
	poolEntries := []weightedPoolEntryV1{
		{Slot: 10, Weight: 100},
		{Slot: 20, Weight: 250},
		{Slot: 30, Weight: 150},
		{Slot: 40, Weight: 300},
		{Slot: 50, Weight: 200},
		{Slot: 60, Weight: 180},
	}
	wmPool := make([]WeightedMember, len(poolEntries))
	for i, e := range poolEntries {
		wmPool[i] = WeightedMember{Slot: e.Slot, Weight: e.Weight}
	}
	workerSlot := uint32(10)
	beaconH2 := sha256.Sum256([]byte("trueopen-vector-five-party-beacon-h2"))
	fivePartySel, err := DrawJointFiveParty("trueopen-devnet-1", beaconH2, segDigest, &workerSlot, wmPool, wmPool)
	if err != nil {
		t.Fatal(err)
	}

	// 8. IVC4 RFC 6962 Merkle vector (steps=2, calls_per_step=1, frames=17, b_lat=2 => T_lat=5, firstLat=3, rem=2 => numChunks=2, n=6)
	ivcTaskHash := sha256.Sum256([]byte("trueopen-vector-ivc4-task-id"))
	ivcReqID := hex.EncodeToString(ivcTaskHash[:])
	ivcSteps, ivcCPS, ivcFrames, ivcBLat := uint64(2), uint64(1), uint64(17), uint64(2)
	ivcChunks, err := IVC4ChunkCount(ivcFrames, ivcBLat)
	if err != nil {
		t.Fatal(err)
	}
	ivcLeafCount, err := IVC4LeafCount(ivcSteps, ivcCPS, ivcFrames, ivcBLat)
	if err != nil {
		t.Fatal(err)
	}
	ivcFileBytes := []byte("MOCK-MP4-DELIVERED-VIDEO-PAYLOAD-IVC4")
	ivcFileSHA := sha256.Sum256(ivcFileBytes)
	var ivcLeaves [][32]byte
	for idx := uint32(0); idx < uint32(ivcSteps*ivcCPS); idx++ {
		lh, err := IVC4LeafHash(IVC4LeafTypeDen, ivcReqID, idx, sha256.Sum256([]byte{'d', 'e', 'n', byte(idx)}))
		if err != nil {
			t.Fatal(err)
		}
		ivcLeaves = append(ivcLeaves, lh)
	}
	zlatLeaf, err := IVC4LeafHash(IVC4LeafTypeZLat, ivcReqID, 0, sha256.Sum256([]byte("ivc4-zlat-0")))
	if err != nil {
		t.Fatal(err)
	}
	ivcLeaves = append(ivcLeaves, zlatLeaf)
	for idx := uint32(0); idx < uint32(ivcChunks); idx++ {
		ch, err := IVC4LeafHash(IVC4LeafTypeChunkFrames, ivcReqID, idx, sha256.Sum256([]byte{'c', 'h', 'k', byte(idx)}))
		if err != nil {
			t.Fatal(err)
		}
		ivcLeaves = append(ivcLeaves, ch)
	}
	ivcFileLeaf, err := IVC4FileLeafHash(ivcReqID, ivcFileSHA)
	if err != nil {
		t.Fatal(err)
	}
	ivcLeaves = append(ivcLeaves, ivcFileLeaf)
	ivcRoot, err := RFC6962MerkleRoot(ivcLeaves)
	if err != nil {
		t.Fatal(err)
	}
	ivcFileIdx := ivcLeafCount - 1
	ivcPath, err := RFC6962AuditPath(ivcLeaves, ivcFileIdx)
	if err != nil {
		t.Fatal(err)
	}
	ivcLeavesHex := make([]string, len(ivcLeaves))
	for i, l := range ivcLeaves {
		ivcLeavesHex[i] = hex.EncodeToString(l[:])
	}
	ivcPathHex := make([]string, len(ivcPath))
	for i, p := range ivcPath {
		ivcPathHex[i] = hex.EncodeToString(p[:])
	}

	// 9. ASR1 RFC 6962 Merkle vector (chunks=2 => leaf_count=4, file_leaf_index=3, 6-key .transcript.json)
	asrTaskHash := sha256.Sum256([]byte("trueopen-vector-asr1-task-id"))
	asrReqID := hex.EncodeToString(asrTaskHash[:])
	audioSHA := sha256.Sum256([]byte("trueopen-vector-canonical-pcm16-wav-audio"))
	transcriptJSON := `{"audio_sha256":"` + hex.EncodeToString(audioSHA[:]) + `","language":"en","model":"whisper-large-v3-turbo","segments":[{"end_ms":2500,"id":0,"start_ms":0,"text":"Hello TrueOpen."},{"end_ms":5000,"id":1,"start_ms":2500,"text":"Deterministic audit."}],"task":"transcribe","text":"Hello TrueOpen. Deterministic audit."}`
	transcriptSHA := sha256.Sum256([]byte(transcriptJSON))
	asrChunks := uint64(2)
	asrLeafCount, err := ASR1LeafCount(asrChunks)
	if err != nil {
		t.Fatal(err)
	}
	asrHeadLeaf, err := ASR1LeafHash(ASR1LeafTypeHead, asrReqID, 0, sha256.Sum256([]byte("asr1-head-0")))
	if err != nil {
		t.Fatal(err)
	}
	asrChunk0Leaf, err := ASR1LeafHash(ASR1LeafTypeChunk, asrReqID, 0, sha256.Sum256([]byte("asr1-chunk-0")))
	if err != nil {
		t.Fatal(err)
	}
	asrChunk1Leaf, err := ASR1LeafHash(ASR1LeafTypeChunk, asrReqID, 1, sha256.Sum256([]byte("asr1-chunk-1")))
	if err != nil {
		t.Fatal(err)
	}
	asrFileLeaf, err := ASR1FileLeafHash(asrReqID, transcriptSHA)
	if err != nil {
		t.Fatal(err)
	}
	asrLeaves := [][32]byte{asrHeadLeaf, asrChunk0Leaf, asrChunk1Leaf, asrFileLeaf}
	asrRoot, err := RFC6962MerkleRoot(asrLeaves)
	if err != nil {
		t.Fatal(err)
	}
	asrFileIdx := asrLeafCount - 1
	asrPath, err := RFC6962AuditPath(asrLeaves, asrFileIdx)
	if err != nil {
		t.Fatal(err)
	}
	asrLeavesHex := make([]string, len(asrLeaves))
	for i, l := range asrLeaves {
		asrLeavesHex[i] = hex.EncodeToString(l[:])
	}
	asrPathHex := make([]string, len(asrPath))
	for i, p := range asrPath {
		asrPathHex[i] = hex.EncodeToString(p[:])
	}

	return multimodalGoldenVectorsV1{
		Schema:  "trueopen-multimodal-adr0047-vectors-v1",
		SpecDoc: "docs/MULTIMODAL_CAS_ASR_IVC4_V1.md",
		Note:    "Deterministic cross-language golden vectors. All keys derive at test time via secp256k1(SHA-256(utf8(seed))); no private keys are stored.",
		TVP2Alg1: tvp2Alg1VectorV1{
			EphemSeedUTF8:        ephemSeed1,
			RecipientSeedUTF8:    recipSeed1,
			Kind:                 "voice",
			PlaintextUTF8:        voicePlain,
			PlaintextSHA256Hex:   hex.EncodeToString(voiceSHA[:]),
			EphemPubkeyHex:       hex.EncodeToString(ephemPub1),
			RecipientPubkeyHex:   hex.EncodeToString(recipPub1),
			SharedX32Hex:         hex.EncodeToString(sharedX32[:]),
			SaltHex:              hex.EncodeToString(salt1[:]),
			HKDFKeyHex:           hex.EncodeToString(hkdfKey1[:]),
			NonceHex:             hex.EncodeToString(nonce1[:]),
			AADHex:               hex.EncodeToString(aad1),
			CiphertextWithTagHex: hex.EncodeToString(ctWithTag1),
			EnvelopeHex:          hex.EncodeToString(env1),
		},
		TVP2Alg2: tvp2Alg2VectorV1{
			EphemSeedUTF8:      ephemSeed1,
			RecipientSeedUTF8:  recipSeed1,
			Kind:               "lora",
			ChunkBytes:         32,
			PlaintextUTF8:      loraPlain,
			PlaintextSHA256Hex: hex.EncodeToString(loraSHA[:]),
			EphemPubkeyHex:     hex.EncodeToString(ephemPub1),
			RecipientPubkeyHex: hex.EncodeToString(recipPub1),
			BaseNonceHex:       hex.EncodeToString(baseNonce2[:]),
			Chunk0NonceHex:     hex.EncodeToString(c0Nonce[:]),
			Chunk0AADHex:       hex.EncodeToString(c0AAD),
			Chunk1NonceHex:     hex.EncodeToString(c1Nonce[:]),
			Chunk1AADHex:       hex.EncodeToString(c1AAD),
			EnvelopeHex:        hex.EncodeToString(streamBuf.Bytes()),
		},
		CASAuthV2: casAuthV2VectorV1{
			Domain:               DomainCASParticipantAuthV2,
			SignerSeedUTF8:       casSignerSeed,
			SignerPubkeyHex:      hex.EncodeToString(casPub),
			ChainID:              casChainID,
			TargetHost:           casTargetHost,
			Method:               casMethod,
			Path:                 casPath,
			Kind:                 "voice",
			ObjectPlainSHA256Hex: hex.EncodeToString(voiceSHA[:]),
			TaskIDHex:            hex.EncodeToString(casTaskID[:]),
			Role:                 CASRoleWinnerWorker,
			RecipientPubkeyHex:   hex.EncodeToString(casPub),
			UnixSec:              casUnixSec,
			PreimageHex:          hex.EncodeToString(casPreimage),
			DigestHex:            hex.EncodeToString(casDigest[:]),
			SignatureHex:         hex.EncodeToString(casSig[:]),
		},
		KCAEADv2: kcAEADV2VectorV1{
			KeyDomain:        DomainKCAEADKeyV2,
			NonceDomain:      DomainKCAEADNonceV2,
			ADDomain:         DomainKeyCommittingAD,
			TagDomain:        DomainKeyCommittingTagV1,
			CEKSeedUTF8:      cekSeed,
			CEKHex:           hex.EncodeToString(cek[:]),
			SegmentDigestHex: hex.EncodeToString(segDigest[:]),
			PlaintextUTF8:    kcPlain,
			PlaintextHex:     hex.EncodeToString([]byte(kcPlain)),
			AEADKeyHex:       hex.EncodeToString(kcKey),
			NonceHex:         hex.EncodeToString(kcNonce),
			ADHex:            hex.EncodeToString(kcAD),
			CiphertextHex:    hex.EncodeToString(kcCiphertext),
			KCTagHex:         hex.EncodeToString(kcTag[:]),
		},
		DLEQFaultV2: dleqFaultV2VectorV1{
			Domain:                   DomainDLEQProofV2,
			PartySeedsUTF8:           partySeeds,
			PartyIndex:               PartyIndexPrimaryProv,
			CEKSeedUTF8:              cekSeed,
			SegmentDigestHex:         hex.EncodeToString(segDigest[:]),
			PlaintextUTF8:            kcPlain,
			RecipientPubkeyHex:       hex.EncodeToString(partyPubs[PartyIndexPrimaryProv]),
			EphemeralPubkeyHex:       hex.EncodeToString(faultEnv.Recipients[PartyIndexPrimaryProv].EphemeralPubKey[:]),
			CorruptedWrappedCEKHex:   hex.EncodeToString(faultEnv.Recipients[PartyIndexPrimaryProv].WrappedCEK[:]),
			CiphertextHex:            hex.EncodeToString(faultEnv.Ciphertext),
			CiphertextSHA256Hex:      hex.EncodeToString(faultEnv.CiphertextSHA256[:]),
			KCTagHex:                 hex.EncodeToString(faultEnv.KCTag[:]),
			SharedPointCompressedHex: hex.EncodeToString(sharedComp[:]),
			ChallengeScalarHex:       hex.EncodeToString(chalScalarBytes[:]),
			ResponseScalarHex:        hex.EncodeToString(dleqProof[64:96]),
			ProofHex:                 hex.EncodeToString(dleqProof[:]),
		},
		EpochAuditSeed: epochAuditSeedVectorV1{
			Domain:              DomainEpochAuditSeedV1,
			ChainID:             "trueopen-devnet-1",
			Epoch:               12,
			VoucherCommitHeight: 500,
			BeaconHeight:        502,
			RawBeaconHex:        hex.EncodeToString(rawBeacon[:]),
			EpochMSTRootHashHex: hex.EncodeToString(mstRootHash[:]),
			Epoch0SeedHex:       hex.EncodeToString(epoch0Seed[:]),
			EpochSeedHex:        hex.EncodeToString(epoch12Seed[:]),
			TotalWorkTokens:     16_384,
			SampleCount:         3,
			RateBps:             10_000,
			VerifiedOffsets:     verifiedOffsets,
		},
		DrawJointFiveParty: drawJointFivePartyVectorV1{
			Domain:           DomainJointFivePartyDrawV1,
			ChainID:          "trueopen-devnet-1",
			BeaconHPlus2Hex:  hex.EncodeToString(beaconH2[:]),
			SegmentDigestHex: hex.EncodeToString(segDigest[:]),
			WorkerSlot:       workerSlot,
			ProverPool:       poolEntries,
			VerifierPool:     poolEntries,
			PrimaryProver:    fivePartySel.PrimaryProver,
			BackupProver:     fivePartySel.BackupProver,
			Verifiers:        fivePartySel.Verifiers,
		},
		IVC4Merkle: ivc4MerkleVectorV1{
			TreePrefixHex:     hex.EncodeToString(append([]byte{0x00}, []byte(IVC4TreeTag)...)),
			RequestID:         ivcReqID,
			Steps:             ivcSteps,
			CallsPerStep:      ivcCPS,
			Frames:            ivcFrames,
			BLat:              ivcBLat,
			NumChunks:         ivcChunks,
			LeafCount:         ivcLeafCount,
			FileLeafIndex:     ivcFileIdx,
			FileUTF8:          string(ivcFileBytes),
			FileSHA256Hex:     hex.EncodeToString(ivcFileSHA[:]),
			LeavesHex:         ivcLeavesHex,
			FileLeafHashHex:   hex.EncodeToString(ivcFileLeaf[:]),
			OutputFilePathHex: ivcPathHex,
			AnchorRootHex:     hex.EncodeToString(ivcRoot[:]),
		},
		ASR1Merkle: asr1MerkleVectorV1{
			TreePrefixHex:      hex.EncodeToString(append([]byte{0x00}, []byte(ASR1TreeTag)...)),
			RequestID:          asrReqID,
			Chunks:             asrChunks,
			LeafCount:          asrLeafCount,
			FileLeafIndex:      asrFileIdx,
			TranscriptJSONUTF8: transcriptJSON,
			FileSHA256Hex:      hex.EncodeToString(transcriptSHA[:]),
			LeavesHex:          asrLeavesHex,
			FileLeafHashHex:    hex.EncodeToString(asrFileLeaf[:]),
			OutputFilePathHex:  asrPathHex,
			AnchorRootHex:      hex.EncodeToString(asrRoot[:]),
		},
	}
}

func mustDecodeHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("expected 32-byte hex, got %q (err=%v)", s, err)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func mustDecodeHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

func TestCrossLanguageGoldenVectorsV1(t *testing.T) {
	vectorPath := filepath.Join("testdata", "multimodal_adr0047_vectors_v1.json")
	expected := buildExpectedMultimodalGoldenVectorsV1(t)

	if os.Getenv("WRITE_MULTIMODAL_GOLDEN_VECTORS") == "1" {
		if err := os.MkdirAll(filepath.Dir(vectorPath), 0o755); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.MarshalIndent(expected, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorPath, append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", vectorPath, err)
	}
	var doc multimodalGoldenVectorsV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode golden vectors: %v", err)
	}
	if !reflect.DeepEqual(doc, expected) {
		t.Fatalf("golden vectors on disk drifted from canonical deterministic derivation")
	}

	// Independently verify every open / verify path from the loaded JSON fields!

	// 1. TVP2 alg=0x01 open & check
	recipPriv1 := derivePublicTestSeedKey(doc.TVP2Alg1.RecipientSeedUTF8)
	plainSHA1 := mustDecodeHex32(t, doc.TVP2Alg1.PlaintextSHA256Hex)
	gotPlain1, err := OpenTVP2Envelope(recipPriv1, doc.TVP2Alg1.Kind, plainSHA1, mustDecodeHexBytes(t, doc.TVP2Alg1.EnvelopeHex))
	if err != nil || string(gotPlain1) != doc.TVP2Alg1.PlaintextUTF8 {
		t.Fatalf("TVP2 alg=1 vector failed OpenTVP2Envelope: err=%v got=%q", err, string(gotPlain1))
	}

	// 2. TVP2 alg=0x02 streaming open & check
	recipPriv2 := derivePublicTestSeedKey(doc.TVP2Alg2.RecipientSeedUTF8)
	plainSHA2 := mustDecodeHex32(t, doc.TVP2Alg2.PlaintextSHA256Hex)
	var out2 bytes.Buffer
	alg2, err := OpenTVP2Stream(&out2, bytes.NewReader(mustDecodeHexBytes(t, doc.TVP2Alg2.EnvelopeHex)), recipPriv2, doc.TVP2Alg2.Kind, plainSHA2)
	if err != nil || alg2 != TVP2AlgECDHSecp256k1ChunkedAES256GCM || out2.String() != doc.TVP2Alg2.PlaintextUTF8 {
		t.Fatalf("TVP2 alg=2 vector failed OpenTVP2Stream: alg=%d err=%v", alg2, err)
	}

	// 3. CASAuthV2 verification
	if err := VerifyCASParticipantAuthV2At(
		mustDecodeHexBytes(t, doc.CASAuthV2.SignerPubkeyHex),
		doc.CASAuthV2.ChainID,
		doc.CASAuthV2.TargetHost,
		doc.CASAuthV2.Method,
		doc.CASAuthV2.Path,
		doc.CASAuthV2.Kind,
		mustDecodeHex32(t, doc.CASAuthV2.ObjectPlainSHA256Hex),
		mustDecodeHex32(t, doc.CASAuthV2.TaskIDHex),
		doc.CASAuthV2.Role,
		mustDecodeHexBytes(t, doc.CASAuthV2.RecipientPubkeyHex),
		doc.CASAuthV2.UnixSec,
		doc.CASAuthV2.UnixSec+120,
		DefaultCASAuthMaxSkewSec,
		mustDecodeHexBytes(t, doc.CASAuthV2.SignatureHex),
	); err != nil {
		t.Fatalf("CASAuthV2 vector failed VerifyCASParticipantAuthV2At: %v", err)
	}

	// 4. KC-AEAD V2 decrypt & KC_tag check
	kcCEK := mustDecodeHex32(t, doc.KCAEADv2.CEKHex)
	kcSeg := mustDecodeHex32(t, doc.KCAEADv2.SegmentDigestHex)
	kcCT := mustDecodeHexBytes(t, doc.KCAEADv2.CiphertextHex)
	gotKCPlain, err := DecryptSegmentOpeningKCAEAD(kcCEK, kcSeg, kcCT)
	if err != nil || string(gotKCPlain) != doc.KCAEADv2.PlaintextUTF8 {
		t.Fatalf("KC-AEAD V2 vector failed DecryptSegmentOpeningKCAEAD: %v", err)
	}
	if ComputeKeyCommittingTag(kcCEK, kcCT) != mustDecodeHex32(t, doc.KCAEADv2.KCTagHex) {
		t.Fatalf("KC-AEAD V2 vector KC_tag mismatch")
	}

	// 5. DLEQ Fault V2 objective verification
	var dleqEnv KeyCommittingOpeningEnvelope
	dleqEnv.SegmentDigest = mustDecodeHex32(t, doc.DLEQFaultV2.SegmentDigestHex)
	dleqEnv.KCTag = mustDecodeHex32(t, doc.DLEQFaultV2.KCTagHex)
	dleqEnv.CiphertextSHA256 = mustDecodeHex32(t, doc.DLEQFaultV2.CiphertextSHA256Hex)
	dleqEnv.Ciphertext = mustDecodeHexBytes(t, doc.DLEQFaultV2.CiphertextHex)
	copy(dleqEnv.Recipients[doc.DLEQFaultV2.PartyIndex].EphemeralPubKey[:], mustDecodeHexBytes(t, doc.DLEQFaultV2.EphemeralPubkeyHex))
	copy(dleqEnv.Recipients[doc.DLEQFaultV2.PartyIndex].WrappedCEK[:], mustDecodeHexBytes(t, doc.DLEQFaultV2.CorruptedWrappedCEKHex))
	var dleqProofBytes [DLEQFaultProofWireSize]byte
	copy(dleqProofBytes[:], mustDecodeHexBytes(t, doc.DLEQFaultV2.ProofHex))
	if err := VerifyDLEQDecryptionFault(dleqEnv, doc.DLEQFaultV2.PartyIndex, mustDecodeHexBytes(t, doc.DLEQFaultV2.RecipientPubkeyHex), dleqProofBytes); err != nil {
		t.Fatalf("DLEQ Fault V2 vector failed VerifyDLEQDecryptionFault: %v", err)
	}

	// 6. IVC4 & ASR1 RFC 6962 audit path verification
	var ivcPath [][32]byte
	for _, h := range doc.IVC4Merkle.OutputFilePathHex {
		ivcPath = append(ivcPath, mustDecodeHex32(t, h))
	}
	if !VerifyRFC6962AuditPath(
		mustDecodeHex32(t, doc.IVC4Merkle.FileLeafHashHex),
		mustDecodeHex32(t, doc.IVC4Merkle.AnchorRootHex),
		doc.IVC4Merkle.FileLeafIndex,
		doc.IVC4Merkle.LeafCount,
		ivcPath,
	) {
		t.Fatalf("IVC4 RFC 6962 audit path verification failed")
	}

	var asrPath [][32]byte
	for _, h := range doc.ASR1Merkle.OutputFilePathHex {
		asrPath = append(asrPath, mustDecodeHex32(t, h))
	}
	if !VerifyRFC6962AuditPath(
		mustDecodeHex32(t, doc.ASR1Merkle.FileLeafHashHex),
		mustDecodeHex32(t, doc.ASR1Merkle.AnchorRootHex),
		doc.ASR1Merkle.FileLeafIndex,
		doc.ASR1Merkle.LeafCount,
		asrPath,
	) {
		t.Fatalf("ASR1 RFC 6962 audit path verification failed")
	}
}

type failingMidStreamReader struct {
	data []byte
	pos  int
	err  error
}

func (f *failingMidStreamReader) Read(p []byte) (int, error) {
	if f.pos >= len(f.data) {
		return 0, f.err
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	if f.pos >= len(f.data) {
		return n, f.err
	}
	return n, nil
}

func TestOpenTVP2StreamErrorClassification_R3CX01(t *testing.T) {
	recipPriv := derivePublicTestSeedKey("r3-cx-01-recipient")
	recipPub := recipPriv.PubKey().SerializeCompressed()
	wrongPriv := derivePublicTestSeedKey("r3-cx-01-wrong-recipient")

	plain := bytes.Repeat([]byte("chunked-tvp2-stream-payload-"), 256)
	plainSHA := sha256.Sum256(plain)

	var env bytes.Buffer
	if err := SealTVP2Stream(&env, bytes.NewReader(plain), recipPub, "lora", plainSHA, 1024); err != nil {
		t.Fatalf("SealTVP2Stream: %v", err)
	}
	full := env.Bytes()

	// 1. Mid-header truncation -> ErrTVP2TransportRead (not ErrTVP2AuthenticationFailed)
	var out bytes.Buffer
	_, err := OpenTVP2Stream(&out, bytes.NewReader(full[:20]), recipPriv, "lora", plainSHA)
	if !errors.Is(err, ErrTVP2TransportRead) || errors.Is(err, ErrTVP2AuthenticationFailed) {
		t.Fatalf("mid-header truncation err = %v, want ErrTVP2TransportRead only", err)
	}

	// 2. Mid-chunk-header / missing final chunk EOF -> ErrTVP2TransportRead
	out.Reset()
	_, err = OpenTVP2Stream(&out, bytes.NewReader(full[:TVP2HeaderBytes+1024+TVP2ChunkFrameHeaderBytes+TVP2GCMTagBytes]), recipPriv, "lora", plainSHA)
	if !errors.Is(err, ErrTVP2TransportRead) || errors.Is(err, ErrTVP2AuthenticationFailed) {
		t.Fatalf("missing final chunk err = %v, want ErrTVP2TransportRead only", err)
	}

	// 3. Mid-chunk TCP reset / custom I/O error -> ErrTVP2TransportRead + underlying error preserved
	ioReset := errors.New("connection reset by peer")
	out.Reset()
	_, err = OpenTVP2Stream(&out, &failingMidStreamReader{data: full[:TVP2HeaderBytes+300], err: ioReset}, recipPriv, "lora", plainSHA)
	if !errors.Is(err, ErrTVP2TransportRead) || !errors.Is(err, ioReset) || errors.Is(err, ErrTVP2AuthenticationFailed) {
		t.Fatalf("mid-chunk reset err = %v, want ErrTVP2TransportRead + ioReset", err)
	}

	// 4. Wrong recipient key / tampered AEAD tag -> ErrTVP2AuthenticationFailed (not ErrTVP2TransportRead)
	out.Reset()
	_, err = OpenTVP2Stream(&out, bytes.NewReader(full), wrongPriv, "lora", plainSHA)
	if !errors.Is(err, ErrTVP2AuthenticationFailed) || errors.Is(err, ErrTVP2TransportRead) {
		t.Fatalf("wrong recipient err = %v, want ErrTVP2AuthenticationFailed only", err)
	}

	tampered := append([]byte(nil), full...)
	tampered[TVP2HeaderBytes+TVP2ChunkFrameHeaderBytes+10] ^= 0xff
	out.Reset()
	_, err = OpenTVP2Stream(&out, bytes.NewReader(tampered), recipPriv, "lora", plainSHA)
	if !errors.Is(err, ErrTVP2AuthenticationFailed) || errors.Is(err, ErrTVP2TransportRead) {
		t.Fatalf("tampered ciphertext err = %v, want ErrTVP2AuthenticationFailed only", err)
	}

	// 5. Trailing garbage after final chunk -> ErrTVP2AuthenticationFailed
	withTrailing := append(append([]byte(nil), full...), 0x42)
	out.Reset()
	_, err = OpenTVP2Stream(&out, bytes.NewReader(withTrailing), recipPriv, "lora", plainSHA)
	if !errors.Is(err, ErrTVP2AuthenticationFailed) {
		t.Fatalf("trailing bytes err = %v, want ErrTVP2AuthenticationFailed", err)
	}

	// 6. Output writer failure -> ErrTVP2OutputWrite
	_, err = OpenTVP2Stream(errWriterStub{}, bytes.NewReader(full), recipPriv, "lora", plainSHA)
	if !errors.Is(err, ErrTVP2OutputWrite) || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("output writer err = %v, want ErrTVP2OutputWrite", err)
	}
}

type errWriterStub struct{}

func (errWriterStub) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
