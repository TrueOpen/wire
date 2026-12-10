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
	nexusAddr := testBech32Addr(t, 7)
	addrRaw, _ := AddressBytes(nexusAddr)
	var addr20 [20]byte
	copy(addr20[:], addrRaw)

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

	// [P1-NEXUS-04] Honest model alias mapping guard
	if err := ValidateHonestModelMapping("Qwen3.8-27B-FP8", "RedHatAI/Qwen3.8-27B-FP8-dynamic"); err != nil {
		t.Fatalf("honest FP8 mapping rejected: %v", err)
	}
	if err := ValidateHonestModelMapping("Qwen3.8-27B-FP8", "qwen3.5-9b-nvfp4-mtp"); err == nil {
		t.Fatalf("dishonest 27B-FP8 -> 9B-NVFP4 downgrade must be rejected")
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
