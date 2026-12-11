package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	"github.com/cosmos/btcutil/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testPrivKey(seed byte) *secp256k1.PrivateKey {
	raw := sha256.Sum256([]byte{seed, seed ^ 0x5a, seed + 17})
	return secp256k1.PrivKeyFromBytes(raw[:])
}

func testBech32Addr(t *testing.T, seed byte) string {
	t.Helper()
	h := sha256.Sum256([]byte{'a', 'd', 'd', 'r', seed})
	conv, err := bech32.ConvertBits(h[:20], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

// Official BLAKE3 test vectors from https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
// (input sequence 0, 1, 2, ..., 250 mod 251, key = "whats the Elvish word for friend").
func TestBLAKE3OfficialVectors(t *testing.T) {
	var key [32]byte
	copy(key[:], []byte("whats the Elvish word for friend"))

	makeInput := func(n int) []byte {
		b := make([]byte, n)
		for i := 0; i < n; i++ {
			b[i] = byte(i % 251)
		}
		return b
	}

	cases := []struct {
		length    int
		hashHex   string
		keyedHex  string
	}{
		{
			length:   0,
			hashHex:  "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
			keyedHex: "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
		},
		{
			length:   1,
			hashHex:  "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
			keyedHex: "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b",
		},
		{
			length:   64,
			hashHex:  "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
			keyedHex: "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6",
		},
		{
			length:   1024,
			hashHex:  "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
			keyedHex: "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
		},
		{
			length:   2049,
			hashHex:  "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
			keyedHex: "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5",
		},
	}

	for _, tc := range cases {
		in := makeInput(tc.length)
		gotHash := BLAKE3Sum256(in)
		if hex.EncodeToString(gotHash[:]) != tc.hashHex {
			t.Fatalf("BLAKE3Sum256(len=%d) = %x, want %s", tc.length, gotHash, tc.hashHex)
		}
		gotKeyed := BLAKE3Keyed(key, in)
		if hex.EncodeToString(gotKeyed[:]) != tc.keyedHex {
			t.Fatalf("BLAKE3Keyed(len=%d) = %x, want %s", tc.length, gotKeyed, tc.keyedHex)
		}
	}
}

func TestSubLeaseDrainingTakeoverAndVoucherConservation(t *testing.T) {
	sessionPriv := testPrivKey(1)
	nexusAPriv := testPrivKey(2)
	workerPriv := testPrivKey(3)
	nexusAAddr := testBech32Addr(t, 2)
	nexusBAddr := testBech32Addr(t, 4)
	workerAddr := testBech32Addr(t, 3)

	sessionID := sha256.Sum256([]byte("session-1"))
	certA := SubLeaseCert{
		ChainID:       "trueopen-devnet-1",
		SessionID:     sessionID,
		NexusOperator: nexusAAddr,
		EpochStart:    10,
		EpochEnd:      12, // 2-epoch rolling span
		SubLeaseSeq:   1,
		MaxCapMicro:   6_000_000, // $6
	}
	if err := certA.Sign(sessionPriv); err != nil {
		t.Fatal(err)
	}
	if err := certA.Verify(sessionPriv.PubKey().SerializeCompressed()); err != nil {
		t.Fatal(err)
	}
	certADigest, _ := certA.Digest()

	// Session escrow = $10 (10_000_000 micro). While certA is DRAINING at height 100..129,
	// certA still locks $6, so Nexus B can initially take at most $4, NOT $6!
	existing := []SubLeaseAllocation{{
		CertDigest:     certADigest,
		NexusOperator:  nexusAAddr,
		MaxCapMicro:    6_000_000,
		SettledMicro:   1_500_000,
		TakeoverHeight: 100,
	}}
	if existing[0].StatusAtHeight(115) != SubLeaseStatusDraining {
		t.Fatalf("expected DRAINING during 30-block window")
	}
	if err := ValidateSessionSubLeaseEscrow(existing, 115, 5_000_000, 10_000_000); !errors.Is(err, ErrSubLeaseCapExceeded) {
		t.Fatalf("expected ErrSubLeaseCapExceeded during DRAINING freeze, got %v", err)
	}
	if err := ValidateSessionSubLeaseEscrow(existing, 115, 4_000_000, 10_000_000); err != nil {
		t.Fatalf("expected $4 lease for %s to fit during DRAINING: %v", nexusBAddr, err)
	}
	// At height 130 (TakeoverHeight + 30), unused $4.5M unlocks automatically!
	if existing[0].StatusAtHeight(130) != SubLeaseStatusReleased {
		t.Fatalf("expected RELEASED at height 130")
	}
	if err := ValidateSessionSubLeaseEscrow(existing, 130, 8_500_000, 10_000_000); err != nil {
		t.Fatalf("expected $8.5M unlocked cap after DRAINING: %v", err)
	}

	// PreDispatchTicket verification
	ticket := PreDispatchTicket{
		ChainID:            "trueopen-devnet-1",
		SessionID:          sessionID,
		SubLeaseDigest:     certADigest,
		NexusOperator:      nexusAAddr,
		WorkerOperator:     workerAddr,
		TicketSeq:          1,
		MaxFeeMicro:        500_000,
		MaxAuditWorkTokens: 4096,
		IssuedHeight:       101,
		ExpiryHeight:       125,
		InputPromptHash:    sha256.Sum256([]byte("prompt")),
	}
	if err := ticket.Sign(nexusAPriv); err != nil {
		t.Fatal(err)
	}
	if err := ticket.Verify(nexusAPriv.PubKey().SerializeCompressed()); err != nil {
		t.Fatal(err)
	}

	// Build 2D MST and DualSignedCumulativeVoucher
	leaves := []MSTLeaf2D{
		{PayloadHash: sha256.Sum256([]byte("seg0-prefill")), FeeMicro: 50_000, AuditWorkTokens: 2048},
		{PayloadHash: sha256.Sum256([]byte("seg1-decode")), FeeMicro: 450_000, AuditWorkTokens: 256},
	}
	mstRoot, err := BuildMST2D(DomainMST2DV1, leaves)
	if err != nil {
		t.Fatal(err)
	}
	voucher := DualSignedCumulativeVoucher{
		ChainID:                   "trueopen-devnet-1",
		SessionID:                 sessionID,
		SubLeaseDigest:            certADigest,
		NexusOperator:             nexusAAddr,
		WorkerOperator:            workerAddr,
		Epoch:                     10,
		VoucherSeq:                1,
		CumulativeFeeMicro:        2_000_000, // prev 1_500_000 + delta 500_000
		CumulativeAuditWorkTokens: 2304,
		EpochMSTRoot:              mstRoot,
		LeafCount:                 uint64(len(leaves)),
	}
	vd, err := voucher.Digest()
	if err != nil {
		t.Fatal(err)
	}
	voucher.NexusSig = SignDigest(nexusAPriv, vd)
	voucher.WorkerSig = SignDigest(workerPriv, vd)
	if err := voucher.VerifyDual(nexusAPriv.PubKey().SerializeCompressed(), workerPriv.PubKey().SerializeCompressed()); err != nil {
		t.Fatal(err)
	}
	if err := AssertVoucherMSTConservation(1_500_000, voucher.CumulativeFeeMicro, mstRoot.FeeMicro); err != nil {
		t.Fatal(err)
	}
	if err := AssertVoucherMSTConservation(1_500_000, voucher.CumulativeFeeMicro+1, mstRoot.FeeMicro); !errors.Is(err, ErrVoucherConservationMismatch) {
		t.Fatalf("expected conservation mismatch on inflated voucher, got %v", err)
	}
}

func TestMST2DComputeWeightedSamplingAndOverflow(t *testing.T) {
	// Prefill has low fee (10 micro) but high compute (4096 work tokens);
	// decode has high fee (500 micro) and 256 work tokens.
	leaves := []MSTLeaf2D{
		{PayloadHash: sha256.Sum256([]byte("prefill-0")), FeeMicro: 10, AuditWorkTokens: 256},
		{PayloadHash: sha256.Sum256([]byte("prefill-1")), FeeMicro: 10, AuditWorkTokens: 256},
		{PayloadHash: sha256.Sum256([]byte("prefill-2")), FeeMicro: 10, AuditWorkTokens: 256},
		{PayloadHash: sha256.Sum256([]byte("decode-0")), FeeMicro: 500, AuditWorkTokens: 256},
		{PayloadHash: sha256.Sum256([]byte("decode-1")), FeeMicro: 250, AuditWorkTokens: 128},
	}
	root, err := BuildMST2D(DomainMST2DV1, leaves)
	if err != nil {
		t.Fatal(err)
	}
	if root.FeeMicro != 780 || root.AuditWorkTokens != 1152 {
		t.Fatalf("unexpected 2d root sums: %+v", root)
	}

	// Verify work offset selection across every boundary
	for _, offset := range []uint64{0, 255, 256, 512, 768, 1024, 1151} {
		idx, leaf, proof, localOff, err := SelectMST2DByWorkOffset(DomainMST2DV1, leaves, offset)
		if err != nil {
			t.Fatalf("offset %d: %v", offset, err)
		}
		ok, verifiedLocal := VerifyMST2DWorkSelectionProof(DomainMST2DV1, root, leaf, idx, uint64(len(leaves)), offset, proof)
		if !ok || verifiedLocal != localOff {
			t.Fatalf("offset %d failed verification (ok=%v got=%d want=%d)", offset, ok, verifiedLocal, localOff)
		}
		// Wrong offset for the same leaf must fail
		wrongOffset := (offset + 512) % root.AuditWorkTokens
		if okWrong, _ := VerifyMST2DWorkSelectionProof(DomainMST2DV1, root, leaf, idx, uint64(len(leaves)), wrongOffset, proof); okWrong {
			t.Fatalf("offset %d proof wrongly verified for offset %d", offset, wrongOffset)
		}
	}

	// Overflow protection
	_, err = BuildMST2D(DomainMST2DV1, []MSTLeaf2D{
		{PayloadHash: sha256.Sum256([]byte("a")), FeeMicro: math.MaxUint64, AuditWorkTokens: 1},
		{PayloadHash: sha256.Sum256([]byte("b")), FeeMicro: 1, AuditWorkTokens: 1},
	})
	if !errors.Is(err, ErrMSTSumOverflow) {
		t.Fatalf("expected ErrMSTSumOverflow, got %v", err)
	}

	// Stratified audit rate: $10 revenue against $2,000 bond at 25% slash, gamma=3 => 3*10 / (2000*0.25) = 30/500 = 6.0% = 600 bps
	rate := ComputeStratifiedAuditRateBps(10_000_000, 2_000_000_000, 3, 1, DefaultDeterrentSlashBps, DefaultAuditFloorBps)
	if rate != 600 {
		t.Fatalf("expected 600 bps (6%%), got %d", rate)
	}
	workerAddr := testBech32Addr(t, 9)
	triggered, offsets, err := DrawStratifiedWorkOffsets("trueopen-devnet-1", sha256.Sum256([]byte("beacon")), workerAddr, 42, 10_000, root.AuditWorkTokens, 2)
	if err != nil || !triggered || len(offsets) != 2 {
		t.Fatalf("expected 2 offsets at 100%% rate, got triggered=%v offsets=%v err=%v", triggered, offsets, err)
	}
}

func TestSubStreamSegmentChainAndM5MicrobatchEscapeHatch(t *testing.T) {
	taskID := sha256.Sum256([]byte("task-seg"))
	gdn1 := sha256.Sum256([]byte("gdn-256"))
	gdn2 := sha256.Sum256([]byte("gdn-384"))
	conv1 := sha256.Sum256([]byte("conv-256"))
	conv2 := sha256.Sum256([]byte("conv-384"))

	seg0 := SubStreamSegmentHeader{
		TaskID:              taskID,
		SegmentIndex:        0,
		IsPrefill:           true,
		StartTokenPos:       0,
		EndTokenPos:         256,
		FeeMicro:            25,
		AuditWorkTokens:     256,
		BoundaryCapsuleRoot: sha256.Sum256([]byte("cap0")),
		SegmentMerkleRoot:   sha256.Sum256([]byte("root0")),
		StartGDNCkptHash:    ZeroGDNStateHash,
		EndGDNCkptHash:      gdn1,
		StartConvTailHash:   ZeroConvTailHash,
		EndConvTailHash:     conv1,
		CumKVMMRRoot:        sha256.Sum256([]byte("kv0")),
	}
	seg1 := SubStreamSegmentHeader{
		TaskID:              taskID,
		SegmentIndex:        1,
		IsPrefill:           false,
		StartTokenPos:       256,
		EndTokenPos:         384,
		FeeMicro:            384,
		AuditWorkTokens:     128,
		BoundaryCapsuleRoot: sha256.Sum256([]byte("cap1")),
		SegmentMerkleRoot:   sha256.Sum256([]byte("root1")),
		PrevSegHash:         seg0.Digest(),
		StartGDNCkptHash:    gdn1,
		EndGDNCkptHash:      gdn2,
		StartConvTailHash:   conv1,
		EndConvTailHash:     conv2,
		CumKVMMRRoot:        sha256.Sum256([]byte("kv1")),
		HasEOS:              true,
	}
	if err := ValidateSegmentChain([]SubStreamSegmentHeader{seg0, seg1}, true); err != nil {
		t.Fatalf("valid segment chain rejected: %v", err)
	}
	bad := seg1
	bad.StartGDNCkptHash = sha256.Sum256([]byte("forged-state"))
	if err := ValidateSegmentChain([]SubStreamSegmentHeader{seg0, bad}, true); err == nil {
		t.Fatalf("forged cross-segment GDN state must be rejected")
	}

	// M=5 rotation & 220-byte ShardMicrobatchHeader + escape hatch idempotent dedup
	p0, b0, elig0 := RotatingAggregatorLeader(8, 5)
	if p0 != 2 || b0 != 3 || elig0 {
		t.Fatalf("unexpected rotation at h=8: p=%d b=%d elig=%v", p0, b0, elig0)
	}
	_, _, elig2 := RotatingAggregatorLeader(10, 5)
	if !elig2 {
		t.Fatalf("backup must become eligible after 2 missed blocks")
	}

	nexusPriv := testPrivKey(7)
	addr20, err := PubkeyToAddr20(nexusPriv.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatalf("PubkeyToAddr20: %v", err)
	}

	mst1, _ := BuildMST2D(DomainMST2DV1, []MSTLeaf2D{seg0.ToMSTLeaf()})
	mst2, _ := BuildMST2D(DomainMST2DV1, []MSTLeaf2D{seg1.ToMSTLeaf()})

	var genesisAcc [32]byte
	acc1 := AdvanceChainAcc(genesisAcc, 1, mst1)
	h1 := ShardMicrobatchHeader{
		NexusAddr20:  addr20,
		MBSeq:        1,
		WindowUnixMs: 1_700_000_002_000,
		MSTRoot:      mst1,
		LeafCount:    1,
		PrevChainAcc: genesisAcc,
		ChainAcc:     acc1,
	}
	copy(h1.NexusSig[:], SignDigest(nexusPriv, h1.SigningDigest("trueopen-devnet-1")))

	wire220 := h1.MarshalCompact220()
	if len(wire220) != 220 {
		t.Fatalf("expected 220 bytes, got %d", len(wire220))
	}
	rt, err := UnmarshalShardMicrobatchCompact220(wire220[:])
	if err != nil || rt != h1 {
		t.Fatalf("220B roundtrip mismatch: err=%v", err)
	}

	acc2 := AdvanceChainAcc(acc1, 2, mst2)
	h2 := ShardMicrobatchHeader{
		NexusAddr20:  addr20,
		MBSeq:        2,
		WindowUnixMs: 1_700_000_004_000,
		MSTRoot:      mst2,
		LeafCount:    1,
		PrevChainAcc: acc1,
		ChainAcc:     acc2,
	}
	copy(h2.NexusSig[:], SignDigest(nexusPriv, h2.SigningDigest("trueopen-devnet-1")))

	// Suppose mb_seq=1 already landed via late GlobalMicrobatchRoot; escape hatch bundling [1, 2] deduplicates mb_seq=1 and applies mb_seq=2 cleanly!
	applied, finalAcc, err := ValidateShardEscapeHatchBundle("trueopen-devnet-1", nexusPriv.PubKey().SerializeCompressed(), 1, acc1, []ShardMicrobatchHeader{h1, h2})
	if err != nil || len(applied) != 1 || applied[0].MBSeq != 2 || finalAcc != acc2 {
		t.Fatalf("escape hatch bundle dedup failed: applied=%d finalAcc=%x err=%v", len(applied), finalAcc, err)
	}

	if CanExpireOnChainHalt(1000, 21000) {
		t.Fatalf("20.000s exact delta must NOT trigger chain halt (>20s required)")
	}
	if !CanExpireOnChainHalt(1000, 21001) {
		t.Fatalf("20.001s block gap must allow EXPIRED_CHAIN_HALT")
	}
}

func TestJointFivePartyKeyCommittingHPKEAnd96ByteDLEQFaultProof(t *testing.T) {
	provers := []WeightedMember{{Slot: 10, Weight: 100}, {Slot: 20, Weight: 200}, {Slot: 30, Weight: 150}}
	verifiers := []WeightedMember{{Slot: 1, Weight: 50}, {Slot: 2, Weight: 50}, {Slot: 3, Weight: 50}, {Slot: 4, Weight: 50}}
	workerSlot := uint32(1)
	sel, err := DrawJointFiveParty("trueopen-devnet-1", sha256.Sum256([]byte("h+2")), sha256.Sum256([]byte("seg")), &workerSlot, provers, verifiers)
	if err != nil {
		t.Fatal(err)
	}
	if sel.PrimaryProver == sel.BackupProver {
		t.Fatalf("primary and backup prover must be distinct")
	}
	for _, v := range sel.Verifiers {
		if v == workerSlot {
			t.Fatalf("worker's own slot must be excluded from panel")
		}
	}

	// Generate 5 party keys {P1, P2, V1, V2, V3}
	var privs [FivePartyCount]*secp256k1.PrivateKey
	var pubs [FivePartyCount][]byte
	for i := 0; i < FivePartyCount; i++ {
		privs[i] = testPrivKey(byte(50 + i))
		pubs[i] = privs[i].PubKey().SerializeCompressed()
	}

	cek := sha256.Sum256([]byte("honest-worker-cek"))
	segDigest := sha256.Sum256([]byte("seg-digest"))
	plaintext := []byte("SLPOPN-15.7MB-compact-opening-payload-with-boundary-capsule")

	env, err := SealKeyCommittingOpening(cek, segDigest, pubs, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	// Every one of {P1, P2, V1, V2, V3} decrypts bit-identical plaintext & verifies KC_tag!
	for i := 0; i < FivePartyCount; i++ {
		gotPT, gotCEK, err := OpenKeyCommittingOpening(env, i, privs[i])
		if err != nil {
			t.Fatalf("party %d failed to open honest envelope: %v", i, err)
		}
		if gotCEK != cek || !bytes.Equal(gotPT, plaintext) {
			t.Fatalf("party %d plaintext/cek mismatch", i)
		}
		// Malicious Prover/Verifier trying to frame an honest Worker MUST fail with ErrNoDecryptionFault!
		if _, err := ProveDLEQDecryptionFault(env, i, privs[i]); !errors.Is(err, ErrNoDecryptionFault) {
			t.Fatalf("honest envelope allowed DLEQ fault proof generation for party %d: %v", i, err)
		}
	}

	// Case A: Malicious Worker corrupts P1's WrappedCEK (feeds fake key to P1 while V1..V3 get real key!)
	framedEnv := env
	framedEnv.Recipients[PartyIndexPrimaryProv].WrappedCEK[0] ^= 0xff
	if _, _, err := OpenKeyCommittingOpening(framedEnv, PartyIndexPrimaryProv, privs[PartyIndexPrimaryProv]); err == nil {
		t.Fatalf("corrupted wrapped CEK should fail OpenKeyCommittingOpening")
	}
	dleqProof, err := ProveDLEQDecryptionFault(framedEnv, PartyIndexPrimaryProv, privs[PartyIndexPrimaryProv])
	if err != nil {
		t.Fatalf("P1 failed to generate 96-byte DLEQ fault proof against framing Worker: %v", err)
	}
	if len(dleqProof) != 96 {
		t.Fatalf("expected 96-byte DLEQ proof, got %d", len(dleqProof))
	}
	if err := VerifyDLEQDecryptionFault(framedEnv, PartyIndexPrimaryProv, pubs[PartyIndexPrimaryProv], dleqProof); err != nil {
		t.Fatalf("valid 96-byte DLEQ fault proof rejected: %v", err)
	}
	// Replaying that same DLEQ proof against the HONEST envelope must be rejected!
	if err := VerifyDLEQDecryptionFault(env, PartyIndexPrimaryProv, pubs[PartyIndexPrimaryProv], dleqProof); !errors.Is(err, ErrNoDecryptionFault) {
		t.Fatalf("DLEQ proof against honest envelope must fail with ErrNoDecryptionFault, got %v", err)
	}
	// Tampering 1 bit in the DLEQ proof scalar z must fail verification!
	tamperedProof := dleqProof
	tamperedProof[70] ^= 0x01
	if err := VerifyDLEQDecryptionFault(framedEnv, PartyIndexPrimaryProv, pubs[PartyIndexPrimaryProv], tamperedProof); !errors.Is(err, ErrDLEQInvalid) {
		t.Fatalf("tampered DLEQ proof must fail with ErrDLEQInvalid, got %v", err)
	}

	// OpeningDAReceipt >= 2/3 staked Panel quorum test
	panelPubs := [3][]byte{pubs[2], pubs[3], pubs[4]}
	daReceipt := OpeningDAReceipt{
		ChainID:          "trueopen-devnet-1",
		TaskID:           sha256.Sum256([]byte("task-1")),
		SegmentDigest:    segDigest,
		CiphertextSHA256: env.CiphertextSHA256,
		KCTag:            env.KCTag,
	}
	daDigest := daReceipt.Digest()
	daReceipt.Votes = []PanelCustodyVote{
		{VerifierIndex: 0, Signature: SignDigest(privs[2], daDigest)},
	}
	if err := daReceipt.VerifyQuorum(panelPubs); err == nil {
		t.Fatalf("1/3 panel signature must not satisfy >=2/3 quorum")
	}
	daReceipt.Votes = append(daReceipt.Votes, PanelCustodyVote{
		VerifierIndex: 2, Signature: SignDigest(privs[4], daDigest),
	})
	if err := daReceipt.VerifyQuorum(panelPubs); err != nil {
		t.Fatalf("2/3 staked panel signatures failed quorum check: %v", err)
	}
}

func TestHomogeneousEnvClassAndVerifierWorkUnitGate(t *testing.T) {
	pool := []EnvClassMember{
		{Slot: 4, Weight: 100, EnvClassID: "blackwell_sm120"},
		{Slot: 1, Weight: 200, EnvClassID: "hopper_sm90"},
		{Slot: 2, Weight: 150, EnvClassID: "blackwell_sm120"},
	}
	filtered := FilterHomogeneousPanelPool(pool, "blackwell_sm120")
	if len(filtered) != 2 || filtered[0].Slot != 2 || filtered[1].Slot != 4 {
		t.Fatalf("unexpected homogeneous pool: %+v", filtered)
	}
	scaled := ComputeScaledVerifyDeadlineBlocks(20, 4000, 1000) // ceil(3.5 * 20 * 4) = 280 blocks
	if scaled != 280 {
		t.Fatalf("expected 280 blocks, got %d", scaled)
	}
	if !ShouldVerifierHandraise(5000, 1000, 10000) {
		t.Fatalf("60%% exact work-unit utilization must be admitted")
	}
	if ShouldVerifierHandraise(5001, 1000, 10000) {
		t.Fatalf("60.01%% work-unit utilization must suppress handraise")
	}
}

func TestHighStake128BitStratifiedRateHonestMappingAndTVP1CAS(t *testing.T) {
	// [P1-WIRE-01] Regression: lockedBondMicro * slashBps >= 2^64 (e.g. 1e17 * 2500 > 2^64).
	// When deltaRevMicro == lockedBondMicro, rate MUST be 10,000 bps (100%), NEVER 10 bps!
	hugeBond := uint64(100_000_000_000_000_000) // 1e17
	if rate := ComputeStratifiedAuditRateBps(hugeBond, hugeBond, 3, 1, DefaultDeterrentSlashBps, DefaultAuditFloorBps); rate != 10_000 {
		t.Fatalf("high-stake full revenue must clamp to 10000 bps, got %d", rate)
	}
	// 1% of hugeBond => 3 * 0.01 / 0.25 = 12% = 1200 bps
	if rate := ComputeStratifiedAuditRateBps(hugeBond/100, hugeBond, 3, 1, DefaultDeterrentSlashBps, DefaultAuditFloorBps); rate != 1200 {
		t.Fatalf("expected 1200 bps on 1e17 bond, got %d", rate)
	}

	// [P1-NEXUS-04 / W-4] Local operator model alias config sanity check
	if err := ValidateOperatorModelAliasSanityCheck("Qwen3.8-27B-FP8", "RedHatAI/Qwen3.8-27B-FP8-dynamic"); err != nil {
		t.Fatalf("honest FP8 mapping rejected: %v", err)
	}
	if err := ValidateOperatorModelAliasSanityCheck("Qwen3.8-27B-FP8", "qwen3.5-9b-nvfp4-mtp"); err == nil {
		t.Fatalf("dishonest 27B-FP8 -> 9B-NVFP4 downgrade must be rejected")
	}
	if err := ValidateOperatorModelAliasSanityCheck("Qwen3.5-9B-FP8", "Qwen3.5-9B-w4a16"); err == nil {
		t.Fatalf("dishonest FP8 -> W4A16 downgrade must be rejected")
	}
	if err := ValidateOperatorModelAliasSanityCheck("Qwen3.5-9B-FP8", "Qwen3.5-9B-4bit"); err == nil {
		t.Fatalf("dishonest FP8 -> 4bit downgrade must be rejected")
	}
	if err := ValidateHonestModelMapping("Qwen3.5-9B-FP8", "Qwen3.5-9B-NVFP4"); err == nil {
		t.Fatalf("dishonest FP8 -> NVFP4 downgrade must be rejected")
	}
	if err := ValidateHonestModelMapping("Qwen3.8-27B-FP8", "Qwen3.5-9B-FP8"); err == nil {
		t.Fatalf("dishonest 27B -> 9B parameter downgrade must be rejected")
	}

	// [P0-API-03 / P0-CORTEX-02] Unified TVP1 MediaCAS envelope & TRUEOPEN_CAS_AUTH_V1
	casKey := sha256.Sum256([]byte("cluster-cas-dek"))
	voicePlain := []byte(`{"ref_codes":[1,2,3],"spk_emb":[0.125,-0.5]}`)
	for _, alg := range []byte{TVP1AlgChaCha20Poly1305, TVP1AlgAES256GCM} {
		env, plainSHA, err := SealTVP1Envelope(alg, casKey, "voice", voicePlain)
		if err != nil {
			t.Fatalf("SealTVP1Envelope alg=%d: %v", alg, err)
		}
		got, err := OpenTVP1Envelope(casKey, "voice", plainSHA, env)
		if err != nil || !bytes.Equal(got, voicePlain) {
			t.Fatalf("OpenTVP1Envelope alg=%d failed: %v", alg, err)
		}
		if _, err := OpenTVP1Envelope(casKey, "lora", plainSHA, env); err == nil {
			t.Fatalf("cross-kind AAD substitution must fail")
		}
	}

	priv := testPrivKey(91)
	objSHA := sha256.Sum256(voicePlain)
	taskID := sha256.Sum256([]byte("task-cas"))
	sig := SignCASParticipantAuth(priv, "voice", objSHA, taskID, CASRoleWinnerWorker, 1_796_880_000)
	if err := VerifyCASParticipantAuth(priv.PubKey().SerializeCompressed(), "voice", objSHA, taskID, CASRoleWinnerWorker, 1_796_880_000, sig); err != nil {
		t.Fatalf("valid CAS participant auth rejected: %v", err)
	}
	if err := VerifyCASParticipantAuth(priv.PubKey().SerializeCompressed(), "voice", objSHA, taskID, "random_miner", 1_796_880_000, sig); err == nil {
		t.Fatalf("invalid CAS role must be rejected")
	}
}

func genDynamicKey(t *testing.T) *secp256k1.PrivateKey {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	return priv
}

func TestAuditRound01_W2_S15_MST2DZeroWorkPaidLeafAndCommittedCount(t *testing.T) {
	validLeaf := MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("valid")), FeeMicro: 100, AuditWorkTokens: 256}
	zeroFeeZeroWork := MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("empty-slot")), FeeMicro: 0, AuditWorkTokens: 0}
	paidZeroWork := MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("sneaky-fee")), FeeMicro: 500_000, AuditWorkTokens: 0}

	// Zero-fee zero-work leaf remains permitted.
	if _, err := BuildMST2D(DomainMST2DV1, []MSTLeaf2D{validLeaf, zeroFeeZeroWork}); err != nil {
		t.Fatalf("zero-fee zero-work leaf should be allowed, got %v", err)
	}

	// [W-2] Positive fee with zero audit work MUST be rejected across construction, proving, selection, and verification.
	if _, err := BuildMST2D(DomainMST2DV1, []MSTLeaf2D{validLeaf, paidZeroWork}); !errors.Is(err, ErrMSTZeroWorkPaidLeaf) {
		t.Fatalf("BuildMST2D must reject zero-work paid leaf, got %v", err)
	}
	if _, err := ProveMST2D(DomainMST2DV1, []MSTLeaf2D{validLeaf, paidZeroWork}, 0); !errors.Is(err, ErrMSTZeroWorkPaidLeaf) {
		t.Fatalf("ProveMST2D must reject zero-work paid leaf, got %v", err)
	}
	if _, _, _, _, err := SelectMST2DByWorkOffset(DomainMST2DV1, []MSTLeaf2D{validLeaf, paidZeroWork}, 0); !errors.Is(err, ErrMSTZeroWorkPaidLeaf) {
		t.Fatalf("SelectMST2DByWorkOffset must reject zero-work paid leaf even after target leaf, got %v", err)
	}

	// Craft a raw forged tree bypassing BuildMST2D to test VerifyMST2DInclusionProof rejection of paid zero-work leaf or sibling.
	n0 := mst2DLeafNode(DomainMST2DV1, validLeaf)
	nPaidZero := mst2DLeafNode(DomainMST2DV1, paidZeroWork)
	framed := treeDomain(DomainMST2DV1)
	var rawBuf []byte
	rawBuf = append(rawBuf, []byte("TRUEOPEN_MST2D_NODE_V1")...)
	rawBuf = append(rawBuf, framed...)
	rawBuf = append(rawBuf, n0.Hash[:]...)
	rawBuf = append(rawBuf, Uint64(n0.FeeMicro)...)
	rawBuf = append(rawBuf, Uint64(n0.AuditWorkTokens)...)
	rawBuf = append(rawBuf, nPaidZero.Hash[:]...)
	rawBuf = append(rawBuf, Uint64(nPaidZero.FeeMicro)...)
	rawBuf = append(rawBuf, Uint64(nPaidZero.AuditWorkTokens)...)
	forgedRoot := MSTNode2D{
		Hash:            sha256.Sum256(rawBuf),
		FeeMicro:        n0.FeeMicro + nPaidZero.FeeMicro,
		AuditWorkTokens: n0.AuditWorkTokens,
	}
	if ok, _ := VerifyMST2DInclusionProof(DomainMST2DV1, forgedRoot, paidZeroWork, 1, 2, []MSTProofStep2D{{Sibling: n0, IsRight: false}}); ok {
		t.Fatalf("VerifyMST2DInclusionProof must reject paid zero-work leaf")
	}
	if ok, _ := VerifyMST2DInclusionProof(DomainMST2DV1, forgedRoot, validLeaf, 0, 2, []MSTProofStep2D{{Sibling: nPaidZero, IsRight: true}}); ok {
		t.Fatalf("VerifyMST2DInclusionProof must reject paid zero-work sibling subtree")
	}

	// [S-15] Odd-node promotion (index=2, count=3) vs forged (index=4, count=5) rejected by VerifyMST2DCommittedProof.
	threeLeaves := []MSTLeaf2D{
		{PayloadHash: sha256.Sum256([]byte("l0")), FeeMicro: 10, AuditWorkTokens: 100},
		{PayloadHash: sha256.Sum256([]byte("l1")), FeeMicro: 20, AuditWorkTokens: 200},
		{PayloadHash: sha256.Sum256([]byte("l2")), FeeMicro: 30, AuditWorkTokens: 300},
	}
	root3, err := BuildMST2D(DomainMST2DV1, threeLeaves)
	if err != nil {
		t.Fatal(err)
	}
	proof2, err := ProveMST2D(DomainMST2DV1, threeLeaves, 2)
	if err != nil {
		t.Fatal(err)
	}
	if ok, wb := VerifyMST2DCommittedProof(DomainMST2DV1, root3, 3, threeLeaves[2], 2, 3, proof2); !ok || wb != 300 {
		t.Fatalf("expected committed count=3 proof to verify, got ok=%v wb=%d", ok, wb)
	}
	if ok, _ := VerifyMST2DCommittedProof(DomainMST2DV1, root3, 3, threeLeaves[2], 4, 5, proof2); ok {
		t.Fatalf("VerifyMST2DCommittedProof must reject forged (index=4, count=5) against committedCount=3")
	}
}

func TestAuditRound01_W3_DeriveEpochAuditSeedAndDrawValidation(t *testing.T) {
	rawBeacon := sha256.Sum256([]byte("drand-vrf-h102"))
	mstRootHash := sha256.Sum256([]byte("epoch-mst-root"))

	// H+1 beacon (101 < 100 + 2) must be rejected so Worker cannot predict beacon before committing voucher at H=100.
	if _, err := DeriveEpochAuditSeed("trueopen-devnet-1", 7, 100, 101, rawBeacon, mstRootHash, true); err == nil {
		t.Fatalf("expected H+1 beacon to be rejected (H+2 required)")
	}
	// Unverified beacon or zero beacon or empty chainID must be rejected.
	if _, err := DeriveEpochAuditSeed("trueopen-devnet-1", 7, 100, 102, rawBeacon, mstRootHash, false); err == nil {
		t.Fatalf("unverified beacon must be rejected")
	}
	if _, err := DeriveEpochAuditSeed("trueopen-devnet-1", 7, 100, 102, [32]byte{}, mstRootHash, true); err == nil {
		t.Fatalf("zero beacon must be rejected")
	}
	if _, err := DeriveEpochAuditSeed("", 7, 100, 102, rawBeacon, mstRootHash, true); err == nil {
		t.Fatalf("empty chainID must be rejected")
	}

	seedEpoch7, err := DeriveEpochAuditSeed("trueopen-devnet-1", 7, 100, 102, rawBeacon, mstRootHash, true)
	if err != nil {
		t.Fatalf("valid H+2 DeriveEpochAuditSeed failed: %v", err)
	}
	seedEpoch8, err := DeriveEpochAuditSeed("trueopen-devnet-1", 8, 100, 102, rawBeacon, mstRootHash, true)
	if err != nil {
		t.Fatal(err)
	}
	if seedEpoch7 == seedEpoch8 {
		t.Fatalf("distinct epochs must derive distinct audit seeds")
	}

	workerAddr := testBech32Addr(t, 12)
	if _, _, err := DrawStratifiedWorkOffsets("", seedEpoch7, workerAddr, 7, 500, 1024, 2); err == nil {
		t.Fatalf("DrawStratifiedWorkOffsets must reject empty chainID")
	}
	if _, _, err := DrawStratifiedWorkOffsets("trueopen-devnet-1", [32]byte{}, workerAddr, 7, 500, 1024, 2); err == nil {
		t.Fatalf("DrawStratifiedWorkOffsets must reject zero beacon")
	}
}

func TestAuditRound01_W5_GlobalMicrobatchDedupAndEscapeHatchPubkeyBinding(t *testing.T) {
	nexusPriv := genDynamicKey(t)
	otherPriv := genDynamicKey(t)
	nexusPub := nexusPriv.PubKey().SerializeCompressed()
	otherPub := otherPriv.PubKey().SerializeCompressed()

	nexusAddr20, err := PubkeyToAddr20(nexusPub)
	if err != nil {
		t.Fatal(err)
	}
	mst, err := BuildMST2D(DomainMST2DV1, []MSTLeaf2D{
		{PayloadHash: sha256.Sum256([]byte("seg-0")), FeeMicro: 250, AuditWorkTokens: 256},
	})
	if err != nil {
		t.Fatal(err)
	}
	var genesisAcc [32]byte
	acc1 := AdvanceChainAcc(genesisAcc, 1, mst)
	h1 := ShardMicrobatchHeader{
		NexusAddr20:  nexusAddr20,
		MBSeq:        1,
		WindowUnixMs: 1_700_000_002_000,
		MSTRoot:      mst,
		LeafCount:    1,
		PrevChainAcc: genesisAcc,
		ChainAcc:     acc1,
	}
	copy(h1.NexusSig[:], SignDigest(nexusPriv, h1.SigningDigest("trueopen-devnet-1")))

	// [W-5a] Duplicate (NexusAddr20, MBSeq) must be rejected instead of double-counting FeeMicro!
	if _, _, err := BuildGlobalMicrobatchMST2D([]ShardMicrobatchHeader{h1, h1}); !errors.Is(err, ErrDuplicateShardMicrobatch) {
		t.Fatalf("expected ErrDuplicateShardMicrobatch on duplicate (NexusAddr20, MBSeq), got %v", err)
	}

	// Distinct MBSeq for the same NexusAddr20 is allowed.
	acc2 := AdvanceChainAcc(acc1, 2, mst)
	h2 := h1
	h2.MBSeq = 2
	h2.PrevChainAcc = acc1
	h2.ChainAcc = acc2
	copy(h2.NexusSig[:], SignDigest(nexusPriv, h2.SigningDigest("trueopen-devnet-1")))
	globalRoot, sorted, err := BuildGlobalMicrobatchMST2D([]ShardMicrobatchHeader{h2, h1})
	if err != nil || len(sorted) != 2 || globalRoot.FeeMicro != 500 {
		t.Fatalf("valid consecutive global microbatch failed: root=%+v err=%v", globalRoot, err)
	}

	// [W-5b] Forged header signed by otherPriv claiming nexusAddr20 MUST fail PubkeyToAddr20 check!
	forged := h1
	copy(forged.NexusSig[:], SignDigest(otherPriv, forged.SigningDigest("trueopen-devnet-1")))
	if _, _, err := ValidateShardEscapeHatchBundle("trueopen-devnet-1", otherPub, 0, genesisAcc, []ShardMicrobatchHeader{forged}); !errors.Is(err, ErrShardSignerMismatch) {
		t.Fatalf("expected ErrShardSignerMismatch when caller pubkey does not own hdr.NexusAddr20, got %v", err)
	}

	// Equivocating prefix at already-anchored curSeq=1 must also be rejected!
	otherMST, _ := BuildMST2D(DomainMST2DV1, []MSTLeaf2D{
		{PayloadHash: sha256.Sum256([]byte("equivocate")), FeeMicro: 999, AuditWorkTokens: 256},
	})
	equivH1 := h1
	equivH1.MSTRoot = otherMST
	equivH1.ChainAcc = AdvanceChainAcc(genesisAcc, 1, otherMST)
	copy(equivH1.NexusSig[:], SignDigest(nexusPriv, equivH1.SigningDigest("trueopen-devnet-1")))
	equivH2 := h2
	equivH2.PrevChainAcc = equivH1.ChainAcc
	equivH2.ChainAcc = AdvanceChainAcc(equivH1.ChainAcc, 2, mst)
	copy(equivH2.NexusSig[:], SignDigest(nexusPriv, equivH2.SigningDigest("trueopen-devnet-1")))
	if _, _, err := ValidateShardEscapeHatchBundle("trueopen-devnet-1", nexusPub, 1, acc1, []ShardMicrobatchHeader{equivH1, equivH2}); err == nil {
		t.Fatalf("equivocating chain_acc on already-anchored mb_seq=1 must be rejected")
	}
}

func TestAuditRound01_W6_S7_S10_S15_W7_FivePartyKCAEADAndDLEQ(t *testing.T) {
	// 1. [W-6 / S-7] EncryptSegmentOpeningKCAEAD binds segmentDigest into key and nonce derivation.
	cek := sha256.Sum256([]byte("reused-cek-test"))
	segA := sha256.Sum256([]byte("segment-A"))
	segB := sha256.Sum256([]byte("segment-B"))
	msg := []byte("identical-opening-bytes-across-two-segments")

	ctA, err := EncryptSegmentOpeningKCAEAD(cek, segA, msg)
	if err != nil {
		t.Fatal(err)
	}
	ctB, err := EncryptSegmentOpeningKCAEAD(cek, segB, msg)
	if err != nil {
		t.Fatal(err)
	}
	// If key+nonce were identical (old bug), ciphertext prefixes (excluding 16B tag) of identical plaintexts would be byte-identical!
	if bytes.Equal(ctA[:len(msg)], ctB[:len(msg)]) {
		t.Fatalf("KC-AEAD reused keystream across distinct segmentDigests!")
	}
	if _, err := DecryptSegmentOpeningKCAEAD(cek, segB, ctA); err == nil {
		t.Fatalf("cross-segment KC-AEAD decryption must fail")
	}

	// 2. [W-6] DrawJointFiveParty ensures drawn Provers {P1, P2} never appear in Verifiers {V1, V2, V3}.
	sharedPool := []WeightedMember{
		{Slot: 1, Weight: 100},
		{Slot: 2, Weight: 100},
		{Slot: 3, Weight: 100},
		{Slot: 4, Weight: 100},
		{Slot: 5, Weight: 100},
	}
	for trial := byte(0); trial < 32; trial++ {
		beacon := sha256.Sum256([]byte{'b', trial})
		seg := sha256.Sum256([]byte{'s', trial})
		sel, err := DrawJointFiveParty("trueopen-devnet-1", beacon, seg, nil, sharedPool, sharedPool)
		if err != nil {
			t.Fatalf("trial %d DrawJointFiveParty failed: %v", trial, err)
		}
		slots := sel.Slots()
		seen := make(map[uint32]bool, FivePartyCount)
		for _, s := range slots {
			if seen[s] {
				t.Fatalf("trial %d duplicate slot %d in 5-party draw %+v", trial, s, slots)
			}
			seen[s] = true
		}
	}
	// Only 4 total overlapping candidates -> after picking 2 provers, only 2 verifiers remain (<3) -> MUST fail!
	if _, err := DrawJointFiveParty("trueopen-devnet-1", sha256.Sum256([]byte("b")), segA, nil, sharedPool[:4], sharedPool[:4]); err == nil {
		t.Fatalf("overlapping 4-member pool must fail 5-party distinct draw")
	}

	// Also verify DrawJointFivePartyDistinctOperators when proverPool and verifierPool use independent slot IDs for the same operator.
	opAddrs := make([]string, 6)
	for i := range opAddrs {
		opAddrs[i] = testBech32Addr(t, byte(80+i))
	}
	opProvers := []OperatorWeightedMember{
		{Slot: 100, Weight: 100, Operator: opAddrs[1]},
		{Slot: 200, Weight: 100, Operator: opAddrs[2]},
	}
	opVerifiers := []OperatorWeightedMember{
		{Slot: 1, Weight: 100, Operator: opAddrs[1]}, // same operator as prover slot 100!
		{Slot: 2, Weight: 100, Operator: opAddrs[2]}, // same operator as prover slot 200!
		{Slot: 3, Weight: 100, Operator: opAddrs[3]},
		{Slot: 4, Weight: 100, Operator: opAddrs[4]},
		{Slot: 5, Weight: 100, Operator: opAddrs[5]},
	}
	opSel, err := DrawJointFivePartyDistinctOperators("trueopen-devnet-1", sha256.Sum256([]byte("op-b")), segA, opAddrs[0], opProvers, opVerifiers)
	if err != nil {
		t.Fatalf("DrawJointFivePartyDistinctOperators failed: %v", err)
	}
	for _, vSlot := range opSel.Verifiers {
		if vSlot == 1 || vSlot == 2 {
			t.Fatalf("verifier slot %d shares operator identity with drawn prover!", vSlot)
		}
	}

	// 3. [S-15, S-10, W-7] VerifyEncryptedShareBundle, DLEQ contextual challenge binding, and W-7 ciphertext hash check.
	var privs [FivePartyCount]*secp256k1.PrivateKey
	var pubs [FivePartyCount][]byte
	for i := 0; i < FivePartyCount; i++ {
		privs[i] = genDynamicKey(t)
		pubs[i] = privs[i].PubKey().SerializeCompressed()
	}
	env, err := SealKeyCommittingOpening(cek, segA, pubs, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEncryptedShareBundle(env.Recipients[:], 0, FivePartyCount); err != nil {
		t.Fatalf("honest share bundle rejected: %v", err)
	}
	if err := VerifyEncryptedShareBundle(env.Recipients[:], 5, FivePartyCount); err == nil {
		t.Fatalf("out-of-range share index must be rejected")
	}
	if err := VerifyEncryptedShareBundle(env.Recipients[:4], 0, 4); err == nil {
		t.Fatalf("wrong share count must be rejected")
	}
	dupShares := env.Recipients
	dupShares[3].EphemeralPubKey = dupShares[0].EphemeralPubKey
	if err := VerifyEncryptedShareBundle(dupShares[:], 0, FivePartyCount); err == nil {
		t.Fatalf("duplicate EphemeralPubKey in share bundle must be rejected")
	}

	// [W-7] Mutating env.Ciphertext on an HONEST envelope without changing CiphertextSHA256
	// MUST fail VerifyDLEQDecryptionFault with ErrDLEQInvalid (0% false-positive framing)!
	locallyBadWrap := env
	locallyBadWrap.Recipients[0].WrappedCEK[0] ^= 0x01
	proofForP0, err := ProveDLEQDecryptionFault(locallyBadWrap, 0, privs[0])
	if err != nil {
		t.Fatal(err)
	}
	tamperedCipherEnv := env
	tamperedCipherEnv.Ciphertext = append([]byte(nil), env.Ciphertext...)
	tamperedCipherEnv.Ciphertext[0] ^= 0xff
	if err := VerifyDLEQDecryptionFault(tamperedCipherEnv, 0, pubs[0], proofForP0); !errors.Is(err, ErrDLEQInvalid) {
		t.Fatalf("[W-7] tampered ciphertext against committed CiphertextSHA256 must fail with ErrDLEQInvalid, got %v", err)
	}

	// [S-10] Replaying proofForP0 under a different SegmentDigest (with identical PK_0 and R_0!)
	// MUST fail Fiat-Shamir challenge verification with ErrDLEQInvalid!
	replayedSegEnv := locallyBadWrap
	replayedSegEnv.SegmentDigest = segB
	if err := VerifyDLEQDecryptionFault(replayedSegEnv, 0, pubs[0], proofForP0); !errors.Is(err, ErrDLEQInvalid) {
		t.Fatalf("[S-10] cross-segment DLEQ replay must fail with ErrDLEQInvalid, got %v", err)
	}
}

func TestAuditRound01_W8_NXS5_VerifyDeadlineAndCASAuthSkew(t *testing.T) {
	// [W-8 / R2-NW-02] ComputeScaledVerifyDeadlineBlocks preserves df59314 consensus compatibility
	// by normalizing baseBlocks == 0 to 1, while capping overflow at MaxScaledVerifyDeadlineBlocks
	// (never MaxUint32). ComputeScaledVerifyDeadlineBlocksChecked strictly rejects baseBlocks == 0.
	if got := ComputeScaledVerifyDeadlineBlocks(0, 0, 1000); got != 1 {
		t.Fatalf("expected 1 for baseBlocks=0 workUnits=0 (df59314 compatibility), got %d", got)
	}
	if got := ComputeScaledVerifyDeadlineBlocks(0, 4000, 1000); got != 14 {
		t.Fatalf("expected ceil(3.5 * 1 * 4) = 14 for baseBlocks=0 workUnits=4000, got %d", got)
	}
	if _, err := ComputeScaledVerifyDeadlineBlocksChecked(0, 4000, 1000); !errors.Is(err, ErrInvalidVerifyDeadlineWindow) {
		t.Fatalf("expected ErrInvalidVerifyDeadlineWindow on baseBlocks=0, got %v", err)
	}
	if _, err := ComputeScaledVerifyDeadlineBlocksChecked(20, 4000, 0); !errors.Is(err, ErrInvalidVerifyDeadlineWindow) {
		t.Fatalf("expected ErrInvalidVerifyDeadlineWindow on baselineWorkUnits=0, got %v", err)
	}
	capped := ComputeScaledVerifyDeadlineBlocks(20, math.MaxUint64, 1)
	if capped != MaxScaledVerifyDeadlineBlocks || capped == math.MaxUint32 {
		t.Fatalf("overflowing workUnits must cap at %d (never MaxUint32), got %d", MaxScaledVerifyDeadlineBlocks, capped)
	}
	if _, err := ComputeScaledVerifyDeadlineBlocksChecked(20, math.MaxUint64, 1); !errors.Is(err, ErrInvalidVerifyDeadlineWindow) {
		t.Fatalf("expected ErrInvalidVerifyDeadlineWindow on overflowing workUnits, got %v", err)
	}
	// Verify large baselineWorkUnits > MaxUint64/10 does not overflow 10*baselineWorkUnits!
	hugeBaseline := uint64(math.MaxUint64 / 4)
	gotHuge, err := ComputeScaledVerifyDeadlineBlocksChecked(20, hugeBaseline, hugeBaseline)
	if err != nil || gotHuge != 70 { // ceil(3.5 * 20 * 1) = 70
		t.Fatalf("expected 70 blocks for equal huge workUnits/baseline, got %d err=%v", gotHuge, err)
	}

	// [NX-S5] CASAuthV1 timestamp skew & int64 overflow protection.
	priv := genDynamicKey(t)
	pub := priv.PubKey().SerializeCompressed()
	objSHA := sha256.Sum256([]byte("cas-obj"))
	taskID := sha256.Sum256([]byte("cas-task"))
	now := uint64(1_796_880_000)
	sig := SignCASParticipantAuth(priv, "voice", objSHA, taskID, CASRoleWinnerWorker, now-120)

	if err := VerifyCASParticipantAuthAt(pub, "voice", objSHA, taskID, CASRoleWinnerWorker, now-120, now, DefaultCASAuthMaxSkewSec, sig); err != nil {
		t.Fatalf("valid CAS auth within 300s skew rejected: %v", err)
	}
	if err := VerifyCASParticipantAuthAt(pub, "voice", objSHA, taskID, CASRoleWinnerWorker, now-120, now+300, DefaultCASAuthMaxSkewSec, sig); err == nil {
		t.Fatalf("stale CAS auth (420s > 300s) must be rejected")
	}
	sigZero := SignCASParticipantAuth(priv, "voice", objSHA, taskID, CASRoleWinnerWorker, 0)
	if err := VerifyCASParticipantAuth(pub, "voice", objSHA, taskID, CASRoleWinnerWorker, 0, sigZero); err == nil {
		t.Fatalf("timestamp 0 must be rejected")
	}
	sigOverflow := SignCASParticipantAuth(priv, "voice", objSHA, taskID, CASRoleWinnerWorker, math.MaxUint64)
	if err := VerifyCASParticipantAuth(pub, "voice", objSHA, taskID, CASRoleWinnerWorker, math.MaxUint64, sigOverflow); err == nil {
		t.Fatalf("uint64>MaxInt64 timestamp must be rejected")
	}
}

func TestAuditRound02_DomainV2_W2RateCap_W3VerifiedDraw_CASAuthV2_TVP2(t *testing.T) {
	// 1. [R2-NW-02] Verify V2 domain tags are active and distinct from deprecated V1 tags.
	if DomainKCAEADKeyV2 != "TRUEOPEN_KC_AEAD_KEY_V2" || DomainKCAEADNonceV2 != "TRUEOPEN_KC_AEAD_NONCE_V2" {
		t.Fatalf("unexpected KC-AEAD V2 domain constants: %q / %q", DomainKCAEADKeyV2, DomainKCAEADNonceV2)
	}
	if DomainDLEQProofV2 != "TRUEOPEN_DLEQ_FAULT_V2" {
		t.Fatalf("unexpected DLEQ V2 domain constant: %q", DomainDLEQProofV2)
	}

	// 2. [W-2] ValidateMST2DLeafRateCap rejects fee stuffing into work=1 leaf with 128-bit overflow safety.
	honestLeaves := []MST2DLeaf{
		{PayloadHash: sha256.Sum256([]byte("seg-0")), FeeMicro: 256_000, AuditWorkTokens: 256},
		{PayloadHash: sha256.Sum256([]byte("seg-1")), FeeMicro: 128_000, AuditWorkTokens: 128},
		{PayloadHash: sha256.Sum256([]byte("pad")), FeeMicro: 0, AuditWorkTokens: 0},
	}
	if err := ValidateMST2DLeafRateCap(honestLeaves, 1_000); err != nil {
		t.Fatalf("honest leaves within 1000 micro/token cap rejected: %v", err)
	}
	stuffedLeaves := []MST2DLeaf{
		{PayloadHash: sha256.Sum256([]byte("work-1-stuffed")), FeeMicro: 500_000, AuditWorkTokens: 1},
		{PayloadHash: sha256.Sum256([]byte("high-work-unpaid")), FeeMicro: 0, AuditWorkTokens: 4096},
	}
	if err := ValidateMST2DLeafRateCap(stuffedLeaves, 1_000); !errors.Is(err, ErrMSTLeafExceedsUnitPriceCap) {
		t.Fatalf("expected ErrMSTLeafExceedsUnitPriceCap on work=1 fee stuffing, got %v", err)
	}
	if _, err := BuildMST2DWithRateCap(DomainMST2DV1, stuffedLeaves, 1_000); !errors.Is(err, ErrMSTLeafExceedsUnitPriceCap) {
		t.Fatalf("expected BuildMST2DWithRateCap to reject work=1 fee stuffing, got %v", err)
	}
	// 128-bit product > 2^64 must NOT overflow to small uint64 and false-reject an honest leaf.
	hugeRateLeaves := []MST2DLeaf{
		{PayloadHash: sha256.Sum256([]byte("huge-cap")), FeeMicro: 1_000_000, AuditWorkTokens: 1 << 40},
	}
	if err := ValidateMST2DLeafRateCap(hugeRateLeaves, 1<<30); err != nil {
		t.Fatalf("128-bit rate*work >= 2^64 falsely rejected honest leaf: %v", err)
	}

	// 3. [W-3] DrawVerifiedEpochStratifiedWorkOffsets enforces H+2 lead without caller verified bool.
	rawBeacon := sha256.Sum256([]byte("proposer-vrf-h202"))
	mstRootHash := sha256.Sum256([]byte("epoch-mst-root-h200"))
	if _, err := DrawVerifiedEpochStratifiedWorkOffsets("trueopen-devnet-1", 200, 201, rawBeacon, mstRootHash, 4096, 2, 10_000); err == nil {
		t.Fatalf("H+1 beacon (201 < 200+2) must be rejected")
	}
	if _, err := DrawVerifiedEpochStratifiedWorkOffsets("trueopen-devnet-1", 0, 2, rawBeacon, mstRootHash, 4096, 2, 10_000); err == nil {
		t.Fatalf("voucherCommitHeight == 0 must be rejected")
	}
	if _, err := DrawVerifiedEpochStratifiedWorkOffsets("trueopen-devnet-1", 200, 202, [32]byte{}, mstRootHash, 4096, 2, 10_000); err == nil {
		t.Fatalf("zero rawBeacon must be rejected")
	}
	if _, err := DrawVerifiedEpochStratifiedWorkOffsets("trueopen-devnet-1", 200, 202, rawBeacon, mstRootHash, 4096, 2, 10_001); err == nil {
		t.Fatalf("rateBps > 10000 must be rejected")
	}
	offsets, err := DrawVerifiedEpochStratifiedWorkOffsets("trueopen-devnet-1", 200, 202, rawBeacon, mstRootHash, 4096, 3, 10_000)
	if err != nil || len(offsets) != 3 {
		t.Fatalf("valid H+2 verified draw failed: offsets=%v err=%v", offsets, err)
	}
	for _, off := range offsets {
		if off >= 4096 {
			t.Fatalf("drawn offset %d >= totalWorkTokens 4096", off)
		}
	}

	// 4. [NX-S5] CASAuthV2 binds chainID, targetHost, HTTP method, HTTP path, recipient pubkey, and 300s skew.
	workerPriv := genDynamicKey(t)
	workerPub := workerPriv.PubKey().SerializeCompressed()
	otherPriv := genDynamicKey(t)
	otherPub := otherPriv.PubKey().SerializeCompressed()
	objSHA := sha256.Sum256([]byte("private-voice-prompt"))
	taskID := sha256.Sum256([]byte("task-cas-v2"))
	now := uint64(1_796_900_000)
	path := "/v1/cas/voice/" + hex.EncodeToString(objSHA[:])

	sigV2, err := SignCASParticipantAuthV2(
		workerPriv,
		"trueopen-devnet-1",
		"Nexus-East.TrueOpen.network:8443",
		"get",
		path,
		"voice",
		objSHA,
		taskID,
		CASRoleWinnerWorker,
		workerPub,
		now-60,
	)
	if err != nil {
		t.Fatalf("SignCASParticipantAuthV2: %v", err)
	}
	if err := VerifyCASParticipantAuthV2At(
		workerPub,
		"trueopen-devnet-1",
		"nexus-east.trueopen.network:8443",
		"GET",
		path,
		"voice",
		objSHA,
		taskID,
		CASRoleWinnerWorker,
		workerPub,
		now-60,
		now,
		DefaultCASAuthMaxSkewSec,
		sigV2[:],
	); err != nil {
		t.Fatalf("valid CASAuthV2 rejected: %v", err)
	}
	// Cross-Builder targetHost replay MUST fail!
	if err := VerifyCASParticipantAuthV2At(
		workerPub, "trueopen-devnet-1", "nexus-west.trueopen.network:8443", "GET", path,
		"voice", objSHA, taskID, CASRoleWinnerWorker, workerPub, now-60, now, DefaultCASAuthMaxSkewSec, sigV2[:],
	); err == nil {
		t.Fatalf("cross-host CASAuthV2 replay must be rejected")
	}
	// Cross-chain replay MUST fail!
	if err := VerifyCASParticipantAuthV2At(
		workerPub, "trueopen-mainnet-1", "nexus-east.trueopen.network:8443", "GET", path,
		"voice", objSHA, taskID, CASRoleWinnerWorker, workerPub, now-60, now, DefaultCASAuthMaxSkewSec, sigV2[:],
	); err == nil {
		t.Fatalf("cross-chain CASAuthV2 replay must be rejected")
	}
	// Cross-method / cross-path replay MUST fail!
	if err := VerifyCASParticipantAuthV2At(
		workerPub, "trueopen-devnet-1", "nexus-east.trueopen.network:8443", "HEAD", path,
		"voice", objSHA, taskID, CASRoleWinnerWorker, workerPub, now-60, now, DefaultCASAuthMaxSkewSec, sigV2[:],
	); err == nil {
		t.Fatalf("cross-method CASAuthV2 replay must be rejected")
	}
	// Signer != recipientCompressedPub substitution MUST fail!
	if _, err := SignCASParticipantAuthV2(
		workerPriv, "trueopen-devnet-1", "nexus-east.trueopen.network:8443", "GET", path,
		"voice", objSHA, taskID, CASRoleWinnerWorker, otherPub, now,
	); err == nil {
		t.Fatalf("recipientCompressedPub != signerPub must be rejected")
	}
	// Timestamp skew > 300s MUST fail!
	if err := VerifyCASParticipantAuthV2At(
		workerPub, "trueopen-devnet-1", "nexus-east.trueopen.network:8443", "GET", path,
		"voice", objSHA, taskID, CASRoleWinnerWorker, workerPub, now-301, now, DefaultCASAuthMaxSkewSec, sigV2[:],
	); err == nil {
		t.Fatalf("CASAuthV2 timestamp skew 301s > 300s must be rejected")
	}

	// 5. [R2-NW-03 / CX-F3] TVP2 alg=0x01 single-shot & alg=0x02 streaming chunked envelopes.
	tvpPlain := bytes.Repeat([]byte("safetensors-lora-weight-block-"), 500) // 15,000 bytes
	env1, plainSHA, err := SealTVP2Envelope(workerPub, "lora", tvpPlain)
	if err != nil {
		t.Fatalf("SealTVP2Envelope: %v", err)
	}
	got1, err := OpenTVP2Envelope(workerPriv, "lora", plainSHA, env1)
	if err != nil || !bytes.Equal(got1, tvpPlain) {
		t.Fatalf("OpenTVP2Envelope alg=1 failed: %v", err)
	}
	if _, err := OpenTVP2Envelope(otherPriv, "lora", plainSHA, env1); err == nil {
		t.Fatalf("wrong recipient private key must fail TVP2 decryption")
	}

	// Test alg=0x02 streaming across multi-chunk, exact-chunk-boundary, and 0-byte edge cases.
	for _, tc := range []struct {
		name      string
		data      []byte
		chunkSize int
	}{
		{"empty", []byte{}, 1024},
		{"exact_one_chunk", bytes.Repeat([]byte{0x42}, 4096), 4096},
		{"exact_two_chunks", bytes.Repeat([]byte{0x7a}, 8192), 4096},
		{"three_chunks_uneven", tvpPlain, 4096},
	} {
		sum := sha256.Sum256(tc.data)
		var streamBuf bytes.Buffer
		if err := SealTVP2Stream(&streamBuf, bytes.NewReader(tc.data), workerPub, "lora", sum, tc.chunkSize); err != nil {
			t.Fatalf("SealTVP2Stream(%s): %v", tc.name, err)
		}
		rawStream := streamBuf.Bytes()
		if rawStream[4] != TVP2AlgECDHSecp256k1ChunkedAES256GCM {
			t.Fatalf("expected alg=0x02, got 0x%02x", rawStream[4])
		}
		var outBuf bytes.Buffer
		alg, err := OpenTVP2Stream(&outBuf, bytes.NewReader(rawStream), workerPriv, "lora", sum)
		if err != nil || alg != TVP2AlgECDHSecp256k1ChunkedAES256GCM || !bytes.Equal(outBuf.Bytes(), tc.data) {
			t.Fatalf("OpenTVP2Stream(%s) failed: alg=%d err=%v", tc.name, alg, err)
		}
		// Truncating final byte or appending trailing byte MUST fail!
		if _, err := OpenTVP2Envelope(workerPriv, "lora", sum, rawStream[:len(rawStream)-1]); err == nil {
			t.Fatalf("truncated alg=2 stream (%s) must be rejected", tc.name)
		}
		if _, err := OpenTVP2Envelope(workerPriv, "lora", sum, append(append([]byte(nil), rawStream...), 0x00)); err == nil {
			t.Fatalf("trailing byte after final chunk (%s) must be rejected", tc.name)
		}
	}
}
