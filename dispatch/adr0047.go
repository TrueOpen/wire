package dispatch

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// ADR-0047 v4.0 canonical protocol domains and parameters.
const (
	DomainSubLeaseCertV1          = "TRUEOPEN_SUBLEASE_CERT_V1"
	DomainPreDispatchTicketV1     = "TRUEOPEN_PRE_DISPATCH_TICKET_V1"
	DomainTokenBoundaryCoSignV1   = "TRUEOPEN_TOKEN_BOUNDARY_COSIGN_V1"
	DomainCumulativeVoucherV1     = "TRUEOPEN_CUMULATIVE_VOUCHER_V1"
	DomainMST2DV1                 = "TRUEOPEN_MST_2D_V1"
	DomainSubStreamSegmentV1      = "TRUEOPEN_SUBSTREAM_SEGMENT_V1"
	DomainShardMicrobatchV1       = "TRUEOPEN_SHARD_MICROBATCH_V1"
	DomainChainAccV1              = "TRUEOPEN_CHAIN_ACC_V1"
	DomainGlobalMicrobatchV1      = "TRUEOPEN_GLOBAL_MICROBATCH_V1"
	DomainStratifiedAuditDrawV1   = "TRUEOPEN_STRATIFIED_AUDIT_DRAW_V1"
	DomainEpochAuditSeedV1        = "TRUEOPEN_EPOCH_AUDIT_SEED_V1"
	DomainJointFivePartyDrawV1    = "TRUEOPEN_JOINT_FIVE_PARTY_DRAW_V1"
	DomainKeyCommittingTagV1 = "TRUEOPEN_KC_V1"
	DomainKCAEADKeyV2        = "TRUEOPEN_KC_AEAD_KEY_V2"
	DomainKCAEADNonceV2      = "TRUEOPEN_KC_AEAD_NONCE_V2"
	DomainKeyCommittingAD    = "TRUEOPEN_KC_AEAD_AD_V1"
	// Deprecated: DomainKCAEADKeyV1 did not bind segmentDigest prior to V2; use DomainKCAEADKeyV2.
	DomainKCAEADKeyV1 = "TRUEOPEN_KC_AEAD_KEY_V1"
	// Deprecated: DomainKCAEADNonceV1 did not bind segmentDigest prior to V2; use DomainKCAEADNonceV2.
	DomainKCAEADNonceV1 = "TRUEOPEN_KC_AEAD_NONCE_V1"
	// Deprecated: legacy alias for DomainKCAEADKeyV1; use DomainKCAEADKeyV2.
	DomainKeyCommittingAEADKeyV1 = DomainKCAEADKeyV1
	// Deprecated: legacy alias for DomainKCAEADNonceV1; use DomainKCAEADNonceV2.
	DomainKeyCommittingAEADNonce = DomainKCAEADNonceV1
	DomainHPKEEphemeralV1        = "HPKE_EPH"
	DomainHPKEWrapV1             = "TRUEOPEN_HPKE_WRAP_V1"
	DomainDLEQProofV2            = "TRUEOPEN_DLEQ_FAULT_V2"
	// Deprecated: DomainDLEQProofV1 omitted generator G, segmentDigest, and partyIdx; use DomainDLEQProofV2.
	DomainDLEQProofV1 = "TRUEOPEN_DLEQ_V1"
	DomainOpeningDAReceiptV1      = "TRUEOPEN_OPENING_DA_RECEIPT_V1"
	DomainProverCustodyAckV1      = "TRUEOPEN_PROVER_CUSTODY_ACK_V1"
	DomainMalformedOpeningV1      = "TRUEOPEN_MALFORMED_OPENING_V1"

	// SubLeaseRollingEpochSpan is the 2-Epoch (120s) rolling SubLeaseCert window.
	SubLeaseRollingEpochSpan uint64 = 2
	// SubLeaseDrainingBlocks is the 30-block (~20s) freeze window during session takeover.
	SubLeaseDrainingBlocks uint64 = 30

	// SubStreamSegmentTokens is the unified 256-token prefill/decode segment size.
	SubStreamSegmentTokens uint32 = 256

	// AggregatorCommitteeSize (M=5) and height-rotation schedule.
	AggregatorCommitteeSize        int    = 5
	AggregatorRotationBlocks       uint64 = 4
	AggregatorBackupTakeoverBlocks uint64 = 2
	ShardEscapeHatchBlocks         uint64 = 6
	MaxBundledShardMicrobatches    int    = 4
	ChainHaltThresholdMs           int64  = 20_000
	ShardMicrobatchWireBytes       int    = 220

	// Deterrent slashing and stratified sampling defaults.
	DefaultDeterrentSlashBps      uint64 = 2500   // 25%
	DefaultAuditFloorBps          uint64 = 10     // 0.1%
	DefaultStratifiedSamples      int    = 2
	MinAuditBeaconLeadBlocks      uint64 = 2      // H+2 unpredictability lead after voucher commit
	VerifierInFlightCapBps        uint64 = 6000   // 60% work-unit handraise cap
	VerifyDeadlineScaleHalfBps    uint64 = 35     // 3.5 * W (35 / 10)
	MaxScaledVerifyDeadlineBlocks uint32 = 17_280 // bounded ~2.8h cap (never math.MaxUint32)

	// Five-party Joint VRF indices: {P1, P2, V1, V2, V3}.
	FivePartyCount         = 5
	PartyIndexPrimaryProv  = 0
	PartyIndexBackupProv   = 1
	PartyIndexVerifier1    = 2
	PartyIndexVerifier2    = 3
	PartyIndexVerifier3    = 4
	DLEQFaultProofWireSize = 96

	// Runtime / verification track identifiers.
	TrackSLP9               = "slp9"
	TrackSLP9VL             = "slp9-vl"
	TrackSLP9Enc            = "slp9-enc"
	TrackIVC4DistilledVideo = "ivc4"
	TrackSpeechTranscribeV1 = "SPEECH_TRANSCRIBE_V1"
	QuantSphereW8A16        = "W8A16"
	QuantSphereW8A8G128     = "W8A8_E4M3_G128"
)

var (
	// ErrMSTSumOverflow rejects arithmetic overflow in 2D Merkle-Sum Tree aggregation.
	ErrMSTSumOverflow = errors.New("dispatch: 2d mst sum overflow")
	// ErrMSTZeroWorkPaidLeaf rejects 2D MST leaves/subtrees carrying positive fee with zero audit work.
	ErrMSTZeroWorkPaidLeaf = errors.New("dispatch: mst2d leaf has positive fee with zero audit work")
	// ErrMSTLeafExceedsUnitPriceCap rejects 2D MST leaves whose fee exceeds maxUnitPriceMicroPerWorkToken * AuditWorkTokens.
	ErrMSTLeafExceedsUnitPriceCap = errors.New("mst2d: leaf fee exceeds max unit price * audit work tokens")
	// ErrDuplicateShardMicrobatch rejects duplicate (NexusAddr20, MBSeq) shard headers in global microbatches.
	ErrDuplicateShardMicrobatch = errors.New("dispatch: duplicate shard microbatch header")
	// ErrShardSignerMismatch rejects shard microbatch headers whose NexusAddr20 does not match the signer pubkey.
	ErrShardSignerMismatch = errors.New("dispatch: shard microbatch nexus_addr20 does not match signer pubkey")
	// ErrInvalidVerifyDeadlineWindow rejects non-positive or overflowing verification deadline windows.
	ErrInvalidVerifyDeadlineWindow = errors.New("dispatch: invalid or overflowing verification deadline window")
	// ErrVoucherConservationMismatch rejects vouchers whose fee delta diverges from the Epoch 2D MST sum.
	ErrVoucherConservationMismatch = errors.New("dispatch: voucher fee delta does not match 2d mst total fee")
	// ErrSubLeaseCapExceeded rejects active/draining SubLeaseCert allocations exceeding session escrow.
	ErrSubLeaseCapExceeded = errors.New("dispatch: active sublease cap sum exceeds session escrow")
	// ErrDLEQInvalid rejects malformed or cryptographically invalid Chaum-Pedersen DLEQ fault proofs.
	ErrDLEQInvalid = errors.New("dispatch: invalid chaum-pedersen dleq proof")
	// ErrNoDecryptionFault rejects DLEQ fault claims when the unwrapped CEK is actually valid.
	ErrNoDecryptionFault = errors.New("dispatch: unwrapped cek satisfies key-commitment and ciphertext")

	// ZeroGDNStateHash commits the canonical all-zero 48-layer fp32 GatedDeltaNet initial state.
	ZeroGDNStateHash = sha256.Sum256([]byte("TRUEOPEN_GDN_ZERO_STATE_V1"))
	// ZeroConvTailHash commits the canonical all-zero 3-token 4-tap causal_conv1d prefix tail.
	ZeroConvTailHash = sha256.Sum256([]byte("TRUEOPEN_CONV_ZERO_TAIL_V1"))
)

func boolByte(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}

func CheckedAddUint64(a, b uint64) (uint64, error) {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return 0, ErrMSTSumOverflow
	}
	return sum, nil
}

// PubkeyToAddr20 derives the canonical 20-byte eth_secp256k1 operator/account address
// (keccak256(pub_uncompressed_xy)[12:32]) from a 33-byte compressed secp256k1 public key.
func PubkeyToAddr20(pubCompressed []byte) ([20]byte, error) {
	var out [20]byte
	if len(pubCompressed) != 33 || (pubCompressed[0] != 0x02 && pubCompressed[0] != 0x03) {
		return out, errors.New("pubkey must be 33-byte compressed secp256k1")
	}
	pub, err := secp256k1.ParsePubKey(pubCompressed)
	if err != nil {
		return out, fmt.Errorf("parse compressed secp256k1 pubkey: %w", err)
	}
	xy := pub.SerializeUncompressed()[1:]
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(xy)
	copy(out[:], h.Sum(nil)[12:32])
	return out, nil
}

// ============================================================================
// 1. Three-Party Delegation: SubLeaseCert -> PreDispatchTicket -> CumulativeVoucher
// ============================================================================

// SubLeaseStatus models the lifecycle of a session -> Nexus SubLeaseCert,
// including the 30-block (~20s) DRAINING freeze during session takeover.
type SubLeaseStatus uint8

const (
	SubLeaseStatusActive SubLeaseStatus = iota + 1
	SubLeaseStatusDraining
	SubLeaseStatusReleased
)

// SubLeaseCert delegates bounded spending authority from a custodial (:3110) or
// isolated (x/shield) session key to a specific Regional Edge Nexus for a 2-Epoch
// rolling window.
type SubLeaseCert struct {
	ChainID        string
	SessionID      [32]byte
	NexusOperator  string
	EpochStart     uint64
	EpochEnd       uint64
	SubLeaseSeq    uint64
	MaxCapMicro    uint64
	SessionSig     []byte
}

func (c SubLeaseCert) Digest() ([32]byte, error) {
	if c.ChainID == "" || c.SubLeaseSeq == 0 || c.MaxCapMicro == 0 {
		return [32]byte{}, fmt.Errorf("invalid sublease parameters")
	}
	if c.EpochEnd < c.EpochStart || c.EpochEnd-c.EpochStart > SubLeaseRollingEpochSpan {
		return [32]byte{}, fmt.Errorf("sublease epoch window [%d,%d] exceeds rolling limit %d", c.EpochStart, c.EpochEnd, SubLeaseRollingEpochSpan)
	}
	nexusRaw, err := AddressBytes(c.NexusOperator)
	if err != nil {
		return [32]byte{}, fmt.Errorf("sublease nexus_operator: %w", err)
	}
	return HashFields(
		DomainSubLeaseCertV1,
		[]byte(c.ChainID),
		c.SessionID[:],
		nexusRaw,
		Uint64(c.EpochStart),
		Uint64(c.EpochEnd),
		Uint64(c.SubLeaseSeq),
		Uint64(c.MaxCapMicro),
	), nil
}

func (c *SubLeaseCert) Sign(sessionPriv *secp256k1.PrivateKey) error {
	digest, err := c.Digest()
	if err != nil {
		return err
	}
	c.SessionSig = SignDigest(sessionPriv, digest)
	return nil
}

func (c SubLeaseCert) Verify(sessionPubCompressed []byte) error {
	digest, err := c.Digest()
	if err != nil {
		return err
	}
	return VerifyDigestSignature(sessionPubCompressed, digest[:], c.SessionSig)
}

// SubLeaseAllocation tracks chain-side accounting for an active or draining SubLeaseCert.
type SubLeaseAllocation struct {
	CertDigest     [32]byte
	NexusOperator  string
	MaxCapMicro    uint64
	SettledMicro   uint64
	TakeoverHeight uint64 // 0 when ACTIVE; >0 when DRAINING started
}

func (a SubLeaseAllocation) StatusAtHeight(currentHeight uint64) SubLeaseStatus {
	if a.TakeoverHeight == 0 {
		return SubLeaseStatusActive
	}
	if currentHeight < a.TakeoverHeight+SubLeaseDrainingBlocks {
		return SubLeaseStatusDraining
	}
	return SubLeaseStatusReleased
}

// LockedCapAtHeight returns the escrow locked by this sublease at currentHeight.
// Once DRAINING (30 blocks) completes, unused cap unlocks 100% back to the session.
func (a SubLeaseAllocation) LockedCapAtHeight(currentHeight uint64) uint64 {
	if a.SettledMicro >= a.MaxCapMicro {
		return a.SettledMicro
	}
	if a.StatusAtHeight(currentHeight) == SubLeaseStatusReleased {
		return a.SettledMicro
	}
	return a.MaxCapMicro
}

// ValidateSessionSubLeaseEscrow enforces sum_{active + draining} LockedCap + candidateCap <= sessionEscrowMicro.
func ValidateSessionSubLeaseEscrow(existing []SubLeaseAllocation, currentHeight uint64, candidateCapMicro uint64, sessionEscrowMicro uint64) error {
	var locked uint64
	for _, alloc := range existing {
		next, err := CheckedAddUint64(locked, alloc.LockedCapAtHeight(currentHeight))
		if err != nil {
			return ErrSubLeaseCapExceeded
		}
		locked = next
	}
	total, err := CheckedAddUint64(locked, candidateCapMicro)
	if err != nil || total > sessionEscrowMicro {
		return ErrSubLeaseCapExceeded
	}
	return nil
}

// PreDispatchTicket binds a Nexus dispatch authorization to a Worker under a SubLeaseCert,
// allowing the Worker to recover compensation during a DRAINING takeover window even if Nexus crashes.
type PreDispatchTicket struct {
	ChainID            string
	SessionID          [32]byte
	SubLeaseDigest     [32]byte
	NexusOperator      string
	WorkerOperator     string
	TicketSeq          uint64
	MaxFeeMicro        uint64
	MaxAuditWorkTokens uint64
	IssuedHeight       uint64
	ExpiryHeight       uint64
	InputPromptHash    [32]byte
	NexusSig           []byte
}

func (t PreDispatchTicket) Digest() ([32]byte, error) {
	if t.ChainID == "" || t.TicketSeq == 0 || t.MaxFeeMicro == 0 || t.ExpiryHeight < t.IssuedHeight {
		return [32]byte{}, fmt.Errorf("invalid pre-dispatch ticket parameters")
	}
	nexusRaw, err := AddressBytes(t.NexusOperator)
	if err != nil {
		return [32]byte{}, fmt.Errorf("ticket nexus_operator: %w", err)
	}
	workerRaw, err := AddressBytes(t.WorkerOperator)
	if err != nil {
		return [32]byte{}, fmt.Errorf("ticket worker_operator: %w", err)
	}
	return HashFields(
		DomainPreDispatchTicketV1,
		[]byte(t.ChainID),
		t.SessionID[:],
		t.SubLeaseDigest[:],
		nexusRaw,
		workerRaw,
		Uint64(t.TicketSeq),
		Uint64(t.MaxFeeMicro),
		Uint64(t.MaxAuditWorkTokens),
		Uint64(t.IssuedHeight),
		Uint64(t.ExpiryHeight),
		t.InputPromptHash[:],
	), nil
}

func (t *PreDispatchTicket) Sign(nexusPriv *secp256k1.PrivateKey) error {
	d, err := t.Digest()
	if err != nil {
		return err
	}
	t.NexusSig = SignDigest(nexusPriv, d)
	return nil
}

func (t PreDispatchTicket) Verify(nexusPubCompressed []byte) error {
	d, err := t.Digest()
	if err != nil {
		return err
	}
	return VerifyDigestSignature(nexusPubCompressed, d[:], t.NexusSig)
}

// TokenBoundaryAttestation commits co-signed prompt/output token counts and hashes between Nexus and Worker.
type TokenBoundaryAttestation struct {
	TaskID               [32]byte
	UncachedPrefillToks  uint32
	CachedPrefillToks    uint32
	DecodeToks           uint32
	FeeMicro             uint64
	PromptTokensHash     [32]byte
	OutputTokensMMRRoot  [32]byte
}

func (a TokenBoundaryAttestation) AuditWorkTokens() uint64 {
	return uint64(a.UncachedPrefillToks) + uint64(a.DecodeToks)
}

func (a TokenBoundaryAttestation) Digest() [32]byte {
	return HashFields(
		DomainTokenBoundaryCoSignV1,
		a.TaskID[:],
		Uint32(a.UncachedPrefillToks),
		Uint32(a.CachedPrefillToks),
		Uint32(a.DecodeToks),
		Uint64(a.FeeMicro),
		a.PromptTokensHash[:],
		a.OutputTokensMMRRoot[:],
	)
}

// DualSignedCumulativeVoucher aggregates high-water cumulative fees and 2D MST commitments
// between a Nexus and a Worker within an Epoch.
type DualSignedCumulativeVoucher struct {
	ChainID                   string
	SessionID                 [32]byte
	SubLeaseDigest            [32]byte
	NexusOperator             string
	WorkerOperator            string
	Epoch                     uint64
	VoucherSeq                uint64
	CumulativeFeeMicro        uint64
	CumulativeAuditWorkTokens uint64
	EpochMSTRoot              MSTNode2D
	LeafCount                 uint64
	NexusSig                  []byte
	WorkerSig                 []byte
}

func (v DualSignedCumulativeVoucher) Digest() ([32]byte, error) {
	if v.ChainID == "" || v.VoucherSeq == 0 {
		return [32]byte{}, fmt.Errorf("invalid cumulative voucher parameters")
	}
	if v.EpochMSTRoot.FeeMicro > 0 && v.EpochMSTRoot.AuditWorkTokens == 0 {
		return [32]byte{}, ErrMSTZeroWorkPaidLeaf
	}
	if v.LeafCount == 0 && (v.EpochMSTRoot.FeeMicro > 0 || v.EpochMSTRoot.AuditWorkTokens > 0) {
		return [32]byte{}, fmt.Errorf("cumulative voucher with zero leaves cannot carry non-zero mst sums")
	}
	nexusRaw, err := AddressBytes(v.NexusOperator)
	if err != nil {
		return [32]byte{}, fmt.Errorf("voucher nexus_operator: %w", err)
	}
	workerRaw, err := AddressBytes(v.WorkerOperator)
	if err != nil {
		return [32]byte{}, fmt.Errorf("voucher worker_operator: %w", err)
	}
	return HashFields(
		DomainCumulativeVoucherV1,
		[]byte(v.ChainID),
		v.SessionID[:],
		v.SubLeaseDigest[:],
		nexusRaw,
		workerRaw,
		Uint64(v.Epoch),
		Uint64(v.VoucherSeq),
		Uint64(v.CumulativeFeeMicro),
		Uint64(v.CumulativeAuditWorkTokens),
		v.EpochMSTRoot.Hash[:],
		Uint64(v.EpochMSTRoot.FeeMicro),
		Uint64(v.EpochMSTRoot.AuditWorkTokens),
		Uint64(v.LeafCount),
	), nil
}

func (v DualSignedCumulativeVoucher) VerifyDual(nexusPubCompressed, workerPubCompressed []byte) error {
	digest, err := v.Digest()
	if err != nil {
		return err
	}
	if err := VerifyDigestSignature(nexusPubCompressed, digest[:], v.NexusSig); err != nil {
		return fmt.Errorf("nexus voucher signature: %w", err)
	}
	if err := VerifyDigestSignature(workerPubCompressed, digest[:], v.WorkerSig); err != nil {
		return fmt.Errorf("worker voucher signature: %w", err)
	}
	return nil
}

// AssertVoucherMSTConservation enforces the exact L5 billing conservation invariant:
// delta(CumulativeVoucher.CumulativeFeeMicro) == EpochMSTRoot.FeeMicro.
func AssertVoucherMSTConservation(prevSettledFeeMicro, newCumulativeFeeMicro, epochMSTTotalFeeMicro uint64) error {
	if newCumulativeFeeMicro < prevSettledFeeMicro {
		return ErrVoucherConservationMismatch
	}
	delta := newCumulativeFeeMicro - prevSettledFeeMicro
	if delta != epochMSTTotalFeeMicro {
		return fmt.Errorf("%w: voucher delta=%d mst_total_fee=%d", ErrVoucherConservationMismatch, delta, epochMSTTotalFeeMicro)
	}
	return nil
}

// ============================================================================
// 2. Two-Dimensional (fee_micro, audit_work_tokens) Merkle-Sum Tree (MST2D)
// ============================================================================

// MSTLeaf2D is one receipt/segment leaf in the 2D Merkle-Sum Tree.
type MSTLeaf2D struct {
	PayloadHash     [32]byte
	FeeMicro        uint64
	AuditWorkTokens uint64
}

// MST2DLeaf is a canonical type alias for MSTLeaf2D.
type MST2DLeaf = MSTLeaf2D

// MSTNode2D commits a subtree digest alongside its exact checked 2D sums.
type MSTNode2D struct {
	Hash            [32]byte
	FeeMicro        uint64
	AuditWorkTokens uint64
}

// MSTProofStep2D is one sibling along a 2D Merkle-Sum Tree inclusion/work-offset proof.
type MSTProofStep2D struct {
	Sibling MSTNode2D
	IsRight bool // true if Sibling is the right child (current node is left child)
}

func validateMST2DDimensions(feeMicro, auditWorkTokens uint64) error {
	if feeMicro > 0 && auditWorkTokens == 0 {
		return ErrMSTZeroWorkPaidLeaf
	}
	return nil
}

// ValidateMST2DLeafRateCap enforces both zero-work paid-leaf rejection and the 128-bit
// overflow-safe per-leaf unit-price cap:
//
//	leaf.FeeMicro <= maxUnitPriceMicroPerWorkToken * leaf.AuditWorkTokens
//
// preventing a dishonest Nexus/Worker pair from stuffing an entire voucher fee cap into a
// low-probability work = 1 leaf while padding high-work leaves with zero fee.
func ValidateMST2DLeafRateCap(leaves []MST2DLeaf, maxUnitPriceMicroPerWorkToken uint64) error {
	for i, l := range leaves {
		if err := validateMST2DDimensions(l.FeeMicro, l.AuditWorkTokens); err != nil {
			return fmt.Errorf("leaf %d: %w", i, err)
		}
		hi, lo := bits.Mul64(maxUnitPriceMicroPerWorkToken, l.AuditWorkTokens)
		if hi == 0 && l.FeeMicro > lo {
			return fmt.Errorf("leaf %d (fee=%d work=%d max_unit_price=%d): %w",
				i, l.FeeMicro, l.AuditWorkTokens, maxUnitPriceMicroPerWorkToken, ErrMSTLeafExceedsUnitPriceCap)
		}
	}
	return nil
}

// BuildMST2DWithRateCap validates ValidateMST2DLeafRateCap across all leaves before building
// the canonical 2D Merkle-Sum Tree.
func BuildMST2DWithRateCap(domain string, leaves []MST2DLeaf, maxUnitPriceMicroPerWorkToken uint64) (MSTNode2D, error) {
	if err := ValidateMST2DLeafRateCap(leaves, maxUnitPriceMicroPerWorkToken); err != nil {
		return MSTNode2D{}, err
	}
	return BuildMST2D(domain, leaves)
}

func mst2DLeafNode(domain string, leaf MSTLeaf2D) MSTNode2D {
	framed := treeDomain(domain)
	h := sha256.Sum256(append(
		append(append([]byte("TRUEOPEN_MST2D_LEAF_V1"), framed...), leaf.PayloadHash[:]...),
		append(Uint64(leaf.FeeMicro), Uint64(leaf.AuditWorkTokens)...)...,
	))
	return MSTNode2D{
		Hash:            h,
		FeeMicro:        leaf.FeeMicro,
		AuditWorkTokens: leaf.AuditWorkTokens,
	}
}

func mst2DParentNode(domain string, left, right MSTNode2D) (MSTNode2D, error) {
	if err := validateMST2DDimensions(left.FeeMicro, left.AuditWorkTokens); err != nil {
		return MSTNode2D{}, err
	}
	if err := validateMST2DDimensions(right.FeeMicro, right.AuditWorkTokens); err != nil {
		return MSTNode2D{}, err
	}
	feeSum, err := CheckedAddUint64(left.FeeMicro, right.FeeMicro)
	if err != nil {
		return MSTNode2D{}, err
	}
	workSum, err := CheckedAddUint64(left.AuditWorkTokens, right.AuditWorkTokens)
	if err != nil {
		return MSTNode2D{}, err
	}
	framed := treeDomain(domain)
	buf := make([]byte, 0, 32+len(framed)+64+32)
	buf = append(buf, []byte("TRUEOPEN_MST2D_NODE_V1")...)
	buf = append(buf, framed...)
	buf = append(buf, left.Hash[:]...)
	buf = append(buf, Uint64(left.FeeMicro)...)
	buf = append(buf, Uint64(left.AuditWorkTokens)...)
	buf = append(buf, right.Hash[:]...)
	buf = append(buf, Uint64(right.FeeMicro)...)
	buf = append(buf, Uint64(right.AuditWorkTokens)...)
	return MSTNode2D{
		Hash:            sha256.Sum256(buf),
		FeeMicro:        feeSum,
		AuditWorkTokens: workSum,
	}, nil
}

// BuildMST2D constructs the canonical 2D Merkle-Sum Tree with odd-node promotion
// and overflow-checked 64-bit sums on both dimensions.
func BuildMST2D(domain string, leaves []MSTLeaf2D) (MSTNode2D, error) {
	if domain == "" {
		domain = DomainMST2DV1
	}
	if len(leaves) == 0 {
		framed := treeDomain(domain)
		return MSTNode2D{
			Hash: sha256.Sum256(append([]byte("TRUEOPEN_MST2D_EMPTY_V1"), framed...)),
		}, nil
	}
	level := make([]MSTNode2D, len(leaves))
	for i, l := range leaves {
		if err := validateMST2DDimensions(l.FeeMicro, l.AuditWorkTokens); err != nil {
			return MSTNode2D{}, fmt.Errorf("leaf %d: %w", i, err)
		}
		level[i] = mst2DLeafNode(domain, l)
	}
	for len(level) > 1 {
		next := make([]MSTNode2D, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			parent, err := mst2DParentNode(domain, level[i], level[i+1])
			if err != nil {
				return MSTNode2D{}, err
			}
			next = append(next, parent)
		}
		level = next
	}
	return level[0], nil
}

// ProveMST2D returns the minimal inclusion & sum-conservation path for leaves[index].
func ProveMST2D(domain string, leaves []MSTLeaf2D, index uint64) ([]MSTProofStep2D, error) {
	if domain == "" {
		domain = DomainMST2DV1
	}
	if len(leaves) == 0 || index >= uint64(len(leaves)) {
		return nil, fmt.Errorf("invalid mst2d leaf index %d (len=%d)", index, len(leaves))
	}
	level := make([]MSTNode2D, len(leaves))
	for i, l := range leaves {
		if err := validateMST2DDimensions(l.FeeMicro, l.AuditWorkTokens); err != nil {
			return nil, fmt.Errorf("leaf %d: %w", i, err)
		}
		level[i] = mst2DLeafNode(domain, l)
	}
	pos := int(index)
	var proof []MSTProofStep2D
	for len(level) > 1 {
		other := pos ^ 1
		if other < len(level) {
			proof = append(proof, MSTProofStep2D{
				Sibling: level[other],
				IsRight: pos&1 == 0,
			})
		}
		next := make([]MSTNode2D, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			parent, err := mst2DParentNode(domain, level[i], level[i+1])
			if err != nil {
				return nil, err
			}
			next = append(next, parent)
		}
		level = next
		pos /= 2
	}
	return proof, nil
}

// VerifyMST2DProof verifies inclusion, sum conservation, and exact tree shape,
// returning (valid, cumulativeWorkBeforeLeaf).
func VerifyMST2DProof(domain string, root MSTNode2D, leaf MSTLeaf2D, index, count uint64, proof []MSTProofStep2D) (bool, uint64) {
	if domain == "" {
		domain = DomainMST2DV1
	}
	if count == 0 || index >= count {
		return false, 0
	}
	if validateMST2DDimensions(leaf.FeeMicro, leaf.AuditWorkTokens) != nil ||
		validateMST2DDimensions(root.FeeMicro, root.AuditWorkTokens) != nil {
		return false, 0
	}
	cur := mst2DLeafNode(domain, leaf)
	used := 0
	var workBefore uint64
	for count > 1 {
		if index^1 < count {
			if used >= len(proof) {
				return false, 0
			}
			step := proof[used]
			used++
			if validateMST2DDimensions(step.Sibling.FeeMicro, step.Sibling.AuditWorkTokens) != nil {
				return false, 0
			}
			expectRight := (index & 1) == 0
			if step.IsRight != expectRight {
				return false, 0
			}
			var err error
			if expectRight {
				cur, err = mst2DParentNode(domain, cur, step.Sibling)
			} else {
				workBefore, err = CheckedAddUint64(workBefore, step.Sibling.AuditWorkTokens)
				if err != nil {
					return false, 0
				}
				cur, err = mst2DParentNode(domain, step.Sibling, cur)
			}
			if err != nil {
				return false, 0
			}
		}
		index /= 2
		count = count/2 + count%2
	}
	if used != len(proof) {
		return false, 0
	}
	ok := cur.Hash == root.Hash && cur.FeeMicro == root.FeeMicro && cur.AuditWorkTokens == root.AuditWorkTokens
	return ok, workBefore
}

// VerifyMST2DInclusionProof verifies an MST2D inclusion proof while enforcing zero-work paid leaf rejection.
func VerifyMST2DInclusionProof(domain string, root MSTNode2D, leaf MSTLeaf2D, index, count uint64, proof []MSTProofStep2D) (bool, uint64) {
	return VerifyMST2DProof(domain, root, leaf, index, count, proof)
}

// VerifyMST2DCommittedProof verifies an MST2D proof strictly bound to an externally committed
// leaf count (e.g. DualSignedCumulativeVoucher.LeafCount or ShardMicrobatchHeader.LeafCount),
// preventing odd-node promotion shape ambiguity across different (index, count) claims.
func VerifyMST2DCommittedProof(domain string, root MSTNode2D, committedLeafCount uint64, leaf MSTLeaf2D, index, count uint64, proof []MSTProofStep2D) (bool, uint64) {
	if committedLeafCount == 0 || count != committedLeafCount || index >= committedLeafCount {
		return false, 0
	}
	return VerifyMST2DProof(domain, root, leaf, index, committedLeafCount, proof)
}

// SelectMST2DByWorkOffset selects the unique leaf covering targetWorkOffset in
// [0, root.AuditWorkTokens) so every unit of matrix-multiply work faces equal audit risk.
func SelectMST2DByWorkOffset(domain string, leaves []MSTLeaf2D, targetWorkOffset uint64) (uint64, MSTLeaf2D, []MSTProofStep2D, uint64, error) {
	for i, l := range leaves {
		if err := validateMST2DDimensions(l.FeeMicro, l.AuditWorkTokens); err != nil {
			return 0, MSTLeaf2D{}, nil, 0, fmt.Errorf("leaf %d: %w", i, err)
		}
	}
	var cum uint64
	for i, l := range leaves {
		if l.AuditWorkTokens == 0 {
			continue
		}
		end, err := CheckedAddUint64(cum, l.AuditWorkTokens)
		if err != nil {
			return 0, MSTLeaf2D{}, nil, 0, err
		}
		if targetWorkOffset < end {
			proof, err := ProveMST2D(domain, leaves, uint64(i))
			if err != nil {
				return 0, MSTLeaf2D{}, nil, 0, err
			}
			return uint64(i), l, proof, targetWorkOffset - cum, nil
		}
		cum = end
	}
	return 0, MSTLeaf2D{}, nil, 0, fmt.Errorf("work offset %d out of range (total=%d)", targetWorkOffset, cum)
}

// VerifyMST2DWorkSelectionProof cryptographically verifies that leaf is the exact
// leaf selected by targetWorkOffset under root.
func VerifyMST2DWorkSelectionProof(domain string, root MSTNode2D, leaf MSTLeaf2D, index, count, targetWorkOffset uint64, proof []MSTProofStep2D) (bool, uint64) {
	if leaf.AuditWorkTokens == 0 || targetWorkOffset >= root.AuditWorkTokens {
		return false, 0
	}
	ok, workBefore := VerifyMST2DProof(domain, root, leaf, index, count, proof)
	if !ok {
		return false, 0
	}
	workAfter, err := CheckedAddUint64(workBefore, leaf.AuditWorkTokens)
	if err != nil {
		return false, 0
	}
	if targetWorkOffset < workBefore || targetWorkOffset >= workAfter {
		return false, 0
	}
	return true, targetWorkOffset - workBefore
}

// ComputeStratifiedAuditRateBps computes the Worker-Epoch stratified audit probability
// in basis points [floorBps, 10000]:
//
//	q_{m,E} = min(1, max(q_floor, (gamma * deltaRevMicro) / (lockedBondMicro * s_deterrent)))
//
// using exact arbitrary-precision big.Int integer arithmetic with ceiling rounding so
// even 18-decimal token stakes (where lockedBondMicro * slashBps >= 2^64) never overflow or under-round.
func ComputeStratifiedAuditRateBps(deltaRevMicro, lockedBondMicro uint64, gammaNum, gammaDen uint64, slashBps, floorBps uint64) uint64 {
	if floorBps > 10_000 {
		floorBps = 10_000
	}
	if deltaRevMicro == 0 || gammaNum == 0 {
		return floorBps
	}
	if lockedBondMicro == 0 || slashBps == 0 || gammaDen == 0 {
		return 10_000
	}
	// Rate in bps = ceil((deltaRevMicro * gammaNum * 100_000_000) / (lockedBondMicro * slashBps * gammaDen))
	num := new(big.Int).SetUint64(deltaRevMicro)
	num.Mul(num, new(big.Int).SetUint64(gammaNum))
	num.Mul(num, big.NewInt(100_000_000))

	den := new(big.Int).SetUint64(lockedBondMicro)
	den.Mul(den, new(big.Int).SetUint64(slashBps))
	den.Mul(den, new(big.Int).SetUint64(gammaDen))

	q, rem := new(big.Int).QuoRem(num, den, new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsUint64() || q.Uint64() > 10_000 {
		return 10_000
	}
	res := q.Uint64()
	if res < floorBps {
		return floorBps
	}
	return res
}

// DeriveEpochAuditSeed derives a height-bound, post-commitment unpredictable 32-byte
// audit seed for Worker-Epoch stratified sampling. It enforces:
//  1. non-empty chainID, verified == true, and non-zero rawBeacon;
//  2. voucherCommitHeight > 0 and beaconHeight >= voucherCommitHeight + MinAuditBeaconLeadBlocks (H+2 lead);
//  3. domain-separated binding over (chainID, epoch, voucherCommitHeight, beaconHeight, epochMSTRootHash, rawBeacon).
func DeriveEpochAuditSeed(
	chainID string,
	epoch uint64,
	voucherCommitHeight uint64,
	beaconHeight uint64,
	rawBeacon [32]byte,
	epochMSTRootHash [32]byte,
	verified bool,
) ([32]byte, error) {
	var zero [32]byte
	if strings.TrimSpace(chainID) == "" {
		return zero, fmt.Errorf("epoch audit seed requires non-empty chain_id")
	}
	if !verified || rawBeacon == zero {
		return zero, fmt.Errorf("epoch audit seed requires verified non-zero beacon randomness")
	}
	if voucherCommitHeight == 0 {
		return zero, fmt.Errorf("epoch audit seed requires positive voucher_commit_height")
	}
	minBeaconHeight, err := CheckedAddUint64(voucherCommitHeight, MinAuditBeaconLeadBlocks)
	if err != nil || beaconHeight < minBeaconHeight {
		return zero, fmt.Errorf("audit beacon height %d must be >= voucher_commit_height (%d) + %d", beaconHeight, voucherCommitHeight, MinAuditBeaconLeadBlocks)
	}
	return HashFields(
		DomainEpochAuditSeedV1,
		[]byte(chainID),
		Uint64(epoch),
		Uint64(voucherCommitHeight),
		Uint64(beaconHeight),
		epochMSTRootHash[:],
		rawBeacon[:],
	), nil
}

// DrawStratifiedWorkOffsets deterministically draws sampleCount unbiased work-token
// offsets in [0, totalWorkTokens) when the Worker-Epoch passes the VRF audit coin flip
// at rateBps (0..10000). Returns (triggered, offsets, error).
func DrawStratifiedWorkOffsets(chainID string, beacon [32]byte, workerOperator string, epoch uint64, rateBps uint64, totalWorkTokens uint64, sampleCount int) (bool, []uint64, error) {
	if strings.TrimSpace(chainID) == "" {
		return false, nil, fmt.Errorf("stratified audit draw requires non-empty chain_id")
	}
	var zeroBeacon [32]byte
	if beacon == zeroBeacon {
		return false, nil, fmt.Errorf("stratified audit draw requires non-zero beacon")
	}
	if rateBps > 10_000 {
		return false, nil, fmt.Errorf("stratified audit rate_bps %d exceeds 10000", rateBps)
	}
	workerRaw, err := AddressBytes(workerOperator)
	if err != nil {
		return false, nil, err
	}
	if totalWorkTokens == 0 || rateBps == 0 || sampleCount <= 0 {
		return false, nil, nil
	}
	if rateBps < 10_000 {
		// Unbiased rejection coin flip in [0, 10_000).
		var coinCounter uint64
		tenK := uint64(10_000)
		threshold := -tenK % tenK
		var roll uint64
		for {
			d := HashFields(DomainStratifiedAuditDrawV1, []byte(chainID), []byte("TRIGGER"), beacon[:], workerRaw, Uint64(epoch), Uint64(coinCounter))
			coinCounter++
			x := binary.BigEndian.Uint64(d[:8])
			if x >= threshold {
				roll = x % 10_000
				break
			}
		}
		if roll >= rateBps {
			return false, nil, nil
		}
	}

	offsets := make([]uint64, 0, sampleCount)
	threshold := -totalWorkTokens % totalWorkTokens
	var counter uint64
	for len(offsets) < sampleCount {
		d := HashFields(DomainStratifiedAuditDrawV1, []byte(chainID), []byte("OFFSET"), beacon[:], workerRaw, Uint64(epoch), Uint64(counter))
		counter++
		x := binary.BigEndian.Uint64(d[:8])
		if x < threshold {
			continue
		}
		offsets = append(offsets, x%totalWorkTokens)
	}
	return true, offsets, nil
}

// DrawVerifiedEpochStratifiedWorkOffsets enforces H+2 post-commitment beacon unpredictability
// internally without trusting a caller-supplied verified boolean:
//  1. validates non-empty chainID, non-zero rawBeacon, voucherCommitHeight > 0, and
//     beaconHeight >= voucherCommitHeight + MinAuditBeaconLeadBlocks (H+2);
//  2. derives the audit seed via DeriveEpochAuditSeed(chainID, 0, voucherCommitHeight, beaconHeight, rawBeacon, epochMSTRootHash, true);
//  3. validates rateBps <= 10000 and draws sampleCount unbiased work-token offsets in [0, totalWorkTokens)
//     when the epoch passes the unbiased [0, 10000) audit trigger roll (returning nil, nil when not triggered).
func DrawVerifiedEpochStratifiedWorkOffsets(
	chainID string,
	voucherCommitHeight, beaconHeight uint64,
	rawBeacon [32]byte,
	epochMSTRootHash [32]byte,
	totalWorkTokens uint64,
	sampleCount int,
	rateBps uint32,
) ([]uint64, error) {
	seed, err := DeriveEpochAuditSeed(chainID, 0, voucherCommitHeight, beaconHeight, rawBeacon, epochMSTRootHash, true)
	if err != nil {
		return nil, err
	}
	if rateBps > 10_000 {
		return nil, fmt.Errorf("stratified audit rate_bps %d exceeds 10000", rateBps)
	}
	if totalWorkTokens == 0 || rateBps == 0 || sampleCount <= 0 {
		return nil, nil
	}
	rate := uint64(rateBps)
	if rate < 10_000 {
		var coinCounter uint64
		tenK := uint64(10_000)
		threshold := -tenK % tenK
		var roll uint64
		for {
			d := HashFields(DomainStratifiedAuditDrawV1, []byte(chainID), []byte("TRIGGER"), seed[:], epochMSTRootHash[:], Uint64(voucherCommitHeight), Uint64(coinCounter))
			coinCounter++
			x := binary.BigEndian.Uint64(d[:8])
			if x >= threshold {
				roll = x % 10_000
				break
			}
		}
		if roll >= rate {
			return nil, nil
		}
	}
	offsets := make([]uint64, 0, sampleCount)
	threshold := -totalWorkTokens % totalWorkTokens
	var counter uint64
	for len(offsets) < sampleCount {
		d := HashFields(DomainStratifiedAuditDrawV1, []byte(chainID), []byte("OFFSET"), seed[:], epochMSTRootHash[:], Uint64(voucherCommitHeight), Uint64(counter))
		counter++
		x := binary.BigEndian.Uint64(d[:8])
		if x < threshold {
			continue
		}
		offsets = append(offsets, x%totalWorkTokens)
	}
	return offsets, nil
}

// DrawVerifiedWorkerEpochStratifiedWorkOffsets derives the H+2 verified epoch audit seed via
// DeriveEpochAuditSeed and draws Worker-bound stratified work-token offsets via DrawStratifiedWorkOffsets.
func DrawVerifiedWorkerEpochStratifiedWorkOffsets(
	chainID string,
	epoch, voucherCommitHeight, beaconHeight uint64,
	rawBeacon [32]byte,
	epochMSTRootHash [32]byte,
	workerOperator string,
	rateBps uint64,
	totalWorkTokens uint64,
	sampleCount int,
) (bool, []uint64, error) {
	seed, err := DeriveEpochAuditSeed(chainID, epoch, voucherCommitHeight, beaconHeight, rawBeacon, epochMSTRootHash, true)
	if err != nil {
		return false, nil, err
	}
	return DrawStratifiedWorkOffsets(chainID, seed, workerOperator, epoch, rateBps, totalWorkTokens, sampleCount)
}

// ============================================================================
// 3. Self-Contained Boundary Capsule SubStreamSegment & Cross-Segment Hash Chain
// ============================================================================

// SubStreamSegmentHeader commits one 256-token prefill or decode segment,
// including its self-contained boundary capsule (S_{256k}, X_in[a-3..a-1])
// and cross-segment state continuity hashes.
type SubStreamSegmentHeader struct {
	TaskID              [32]byte
	SegmentIndex        uint32
	IsPrefill           bool
	StartTokenPos       uint32
	EndTokenPos         uint32 // exclusive: [StartTokenPos, EndTokenPos), 1 <= End-Start <= 256
	FeeMicro            uint64
	AuditWorkTokens     uint64
	BoundaryCapsuleRoot [32]byte // commits encapsulated (S_{a}, X_in[a-3..a-1])
	SegmentMerkleRoot   [32]byte // commits segment columns + boundary capsule leaf + optional EOS leaf
	PrevSegHash         [32]byte
	StartGDNCkptHash    [32]byte
	EndGDNCkptHash      [32]byte
	StartConvTailHash   [32]byte
	EndConvTailHash     [32]byte
	CumKVMMRRoot        [32]byte
	HasEOS              bool
}

func (s SubStreamSegmentHeader) Digest() [32]byte {
	return HashFields(
		DomainSubStreamSegmentV1,
		s.TaskID[:],
		Uint32(s.SegmentIndex),
		boolByte(s.IsPrefill),
		Uint32(s.StartTokenPos),
		Uint32(s.EndTokenPos),
		Uint64(s.FeeMicro),
		Uint64(s.AuditWorkTokens),
		s.BoundaryCapsuleRoot[:],
		s.SegmentMerkleRoot[:],
		s.PrevSegHash[:],
		s.StartGDNCkptHash[:],
		s.EndGDNCkptHash[:],
		s.StartConvTailHash[:],
		s.EndConvTailHash[:],
		s.CumKVMMRRoot[:],
		boolByte(s.HasEOS),
	)
}

func (s SubStreamSegmentHeader) ToMSTLeaf() MSTLeaf2D {
	return MSTLeaf2D{
		PayloadHash:     s.Digest(),
		FeeMicro:        s.FeeMicro,
		AuditWorkTokens: s.AuditWorkTokens,
	}
}

// ValidateSegmentChain verifies cross-segment cryptographic state continuity,
// 256-token boundary limits, initial ZERO_STATE enforcement, and EOS termination rules.
func ValidateSegmentChain(segments []SubStreamSegmentHeader, requireCompleteStream bool) error {
	if len(segments) == 0 {
		return fmt.Errorf("empty segment chain")
	}
	var zero [32]byte
	seenDecode := false
	for i, seg := range segments {
		if seg.SegmentIndex != uint32(i) {
			return fmt.Errorf("segment %d has non-sequential index %d", i, seg.SegmentIndex)
		}
		if seg.EndTokenPos <= seg.StartTokenPos || seg.EndTokenPos-seg.StartTokenPos > SubStreamSegmentTokens {
			return fmt.Errorf("segment %d invalid token span [%d,%d)", i, seg.StartTokenPos, seg.EndTokenPos)
		}
		if seg.AuditWorkTokens != uint64(seg.EndTokenPos-seg.StartTokenPos) {
			return fmt.Errorf("segment %d audit_work_tokens=%d != token span %d", i, seg.AuditWorkTokens, seg.EndTokenPos-seg.StartTokenPos)
		}
		if seg.IsPrefill && seenDecode {
			return fmt.Errorf("segment %d prefill cannot follow decode segment", i)
		}
		if !seg.IsPrefill {
			seenDecode = true
		}
		if seg.HasEOS && (seg.IsPrefill || i != len(segments)-1) {
			return fmt.Errorf("segment %d EOS flag only permitted on terminal decode segment", i)
		}
		if i == 0 {
			if seg.StartTokenPos != 0 {
				return fmt.Errorf("segment 0 must start at token position 0")
			}
			if seg.PrevSegHash != zero {
				return fmt.Errorf("segment 0 prev_seg_hash must be zero")
			}
			if seg.StartGDNCkptHash != ZeroGDNStateHash {
				return fmt.Errorf("segment 0 start_gdn_ckpt_hash must equal ZERO_STATE")
			}
			if seg.StartConvTailHash != ZeroConvTailHash {
				return fmt.Errorf("segment 0 start_conv_tail_hash must equal ZERO_CONV_TAIL")
			}
		} else {
			prev := segments[i-1]
			if seg.TaskID != prev.TaskID {
				return fmt.Errorf("segment %d task_id mismatch", i)
			}
			if seg.StartTokenPos != prev.EndTokenPos {
				return fmt.Errorf("segment %d start_token_pos=%d != prev end=%d", i, seg.StartTokenPos, prev.EndTokenPos)
			}
			if seg.PrevSegHash != prev.Digest() {
				return fmt.Errorf("segment %d prev_seg_hash broken", i)
			}
			if seg.StartGDNCkptHash != prev.EndGDNCkptHash {
				return fmt.Errorf("segment %d GDN checkpoint state hash discontinuity", i)
			}
			if seg.StartConvTailHash != prev.EndConvTailHash {
				return fmt.Errorf("segment %d causal_conv1d tail hash discontinuity", i)
			}
		}
	}
	if requireCompleteStream && !segments[len(segments)-1].HasEOS {
		return fmt.Errorf("completed stream missing terminal EOS commitment")
	}
	return nil
}

// ============================================================================
// 4. M=5 Height-Rotated Global Microbatch & 3s Direct-Shard Escape Hatch
// ============================================================================

// RotatingAggregatorLeader returns the deterministic primary leader index,
// backup leader index, and whether the backup is eligible to take over at height
// (`leader = (height / 4) mod M`, backup eligible after 2 missed blocks in the 4-block slot).
func RotatingAggregatorLeader(height uint64, committeeSize int) (primaryIdx int, backupIdx int, backupEligible bool) {
	if committeeSize <= 0 {
		committeeSize = AggregatorCommitteeSize
	}
	slot := height / AggregatorRotationBlocks
	primaryIdx = int(slot % uint64(committeeSize))
	backupIdx = (primaryIdx + 1) % committeeSize
	backupEligible = (height % AggregatorRotationBlocks) >= AggregatorBackupTakeoverBlocks
	return primaryIdx, backupIdx, backupEligible
}

// AdvanceChainAcc computes the monotonic gap-free microbatch accumulator:
// chain_acc_k = H("TRUEOPEN_CHAIN_ACC_V1", chain_acc_{k-1}, mb_seq, mst_root).
func AdvanceChainAcc(prevAcc [32]byte, mbSeq uint64, mstRoot MSTNode2D) [32]byte {
	return HashFields(
		DomainChainAccV1,
		prevAcc[:],
		Uint64(mbSeq),
		mstRoot.Hash[:],
		Uint64(mstRoot.FeeMicro),
		Uint64(mstRoot.AuditWorkTokens),
	)
}

// ShardMicrobatchHeader is the compact 220-byte header multicast every 2s
// by each Regional Edge Nexus to the M=5 rotating L4 Aggregators.
type ShardMicrobatchHeader struct {
	NexusAddr20   [20]byte
	MBSeq         uint64
	WindowUnixMs  uint64
	MSTRoot       MSTNode2D
	LeafCount     uint32
	PrevChainAcc  [32]byte
	ChainAcc      [32]byte
	NexusSig      [64]byte
}

func (h ShardMicrobatchHeader) SigningDigest(chainID string) [32]byte {
	return HashFields(
		DomainShardMicrobatchV1,
		[]byte(chainID),
		h.NexusAddr20[:],
		Uint64(h.MBSeq),
		Uint64(h.WindowUnixMs),
		h.MSTRoot.Hash[:],
		Uint64(h.MSTRoot.FeeMicro),
		Uint64(h.MSTRoot.AuditWorkTokens),
		Uint32(h.LeafCount),
		h.PrevChainAcc[:],
		h.ChainAcc[:],
	)
}

// MarshalCompact220 serializes ShardMicrobatchHeader into its exact 220-byte wire frame:
// 20 (NexusAddr20) + 8 (MBSeq) + 8 (WindowUnixMs) + 32 (MSTHash) + 8 (Fee) + 8 (Work) +
// 4 (LeafCount) + 4 (Version=1) + 32 (PrevAcc) + 32 (ChainAcc) + 64 (Sig) = 220 bytes.
func (h ShardMicrobatchHeader) MarshalCompact220() [ShardMicrobatchWireBytes]byte {
	var out [ShardMicrobatchWireBytes]byte
	copy(out[0:20], h.NexusAddr20[:])
	binary.BigEndian.PutUint64(out[20:28], h.MBSeq)
	binary.BigEndian.PutUint64(out[28:36], h.WindowUnixMs)
	copy(out[36:68], h.MSTRoot.Hash[:])
	binary.BigEndian.PutUint64(out[68:76], h.MSTRoot.FeeMicro)
	binary.BigEndian.PutUint64(out[76:84], h.MSTRoot.AuditWorkTokens)
	binary.BigEndian.PutUint32(out[84:88], h.LeafCount)
	binary.BigEndian.PutUint32(out[88:92], 1) // wire version 1
	copy(out[92:124], h.PrevChainAcc[:])
	copy(out[124:156], h.ChainAcc[:])
	copy(out[156:220], h.NexusSig[:])
	return out
}

func UnmarshalShardMicrobatchCompact220(raw []byte) (ShardMicrobatchHeader, error) {
	var h ShardMicrobatchHeader
	if len(raw) != ShardMicrobatchWireBytes {
		return h, fmt.Errorf("expected %d-byte shard microbatch header, got %d", ShardMicrobatchWireBytes, len(raw))
	}
	if v := binary.BigEndian.Uint32(raw[88:92]); v != 1 {
		return h, fmt.Errorf("unsupported shard microbatch wire version %d", v)
	}
	copy(h.NexusAddr20[:], raw[0:20])
	h.MBSeq = binary.BigEndian.Uint64(raw[20:28])
	h.WindowUnixMs = binary.BigEndian.Uint64(raw[28:36])
	copy(h.MSTRoot.Hash[:], raw[36:68])
	h.MSTRoot.FeeMicro = binary.BigEndian.Uint64(raw[68:76])
	h.MSTRoot.AuditWorkTokens = binary.BigEndian.Uint64(raw[76:84])
	h.LeafCount = binary.BigEndian.Uint32(raw[84:88])
	copy(h.PrevChainAcc[:], raw[92:124])
	copy(h.ChainAcc[:], raw[124:156])
	copy(h.NexusSig[:], raw[156:220])
	return h, nil
}

func (h ShardMicrobatchHeader) ValidateContinuity(lastAnchoredMBSeq uint64, lastChainAcc [32]byte) error {
	if h.MBSeq != lastAnchoredMBSeq+1 {
		return fmt.Errorf("non-contiguous mb_seq: got %d want %d", h.MBSeq, lastAnchoredMBSeq+1)
	}
	if h.PrevChainAcc != lastChainAcc {
		return fmt.Errorf("prev_chain_acc mismatch at mb_seq %d", h.MBSeq)
	}
	expected := AdvanceChainAcc(h.PrevChainAcc, h.MBSeq, h.MSTRoot)
	if h.ChainAcc != expected {
		return fmt.Errorf("chain_acc integrity check failed at mb_seq %d", h.MBSeq)
	}
	return nil
}

// ToGlobalMSTLeaf maps a ShardMicrobatchHeader into its canonical global microbatch
// 2D MST leaf, binding h.ChainAcc (which cryptographically chains all prior microbatches
// and h.MSTRoot) with (FeeMicro, AuditWorkTokens). Both L4 Nexus Aggregators and
// L5 Chain Keepers MUST use this single constructor.
func (h ShardMicrobatchHeader) ToGlobalMSTLeaf() MSTLeaf2D {
	return MSTLeaf2D{
		PayloadHash:     h.ChainAcc,
		FeeMicro:        h.MSTRoot.FeeMicro,
		AuditWorkTokens: h.MSTRoot.AuditWorkTokens,
	}
}

// BuildGlobalMicrobatchMST2D sorts shard headers deterministically by (NexusAddr20, MBSeq),
// rejects duplicate (NexusAddr20, MBSeq) entries, and computes the canonical
// DomainGlobalMicrobatchV1 2D Merkle-Sum Tree root.
func BuildGlobalMicrobatchMST2D(headers []ShardMicrobatchHeader) (MSTNode2D, []ShardMicrobatchHeader, error) {
	sorted := append([]ShardMicrobatchHeader(nil), headers...)
	sort.Slice(sorted, func(i, j int) bool {
		if cmp := bytes.Compare(sorted[i].NexusAddr20[:], sorted[j].NexusAddr20[:]); cmp != 0 {
			return cmp < 0
		}
		return sorted[i].MBSeq < sorted[j].MBSeq
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i].NexusAddr20 == sorted[i-1].NexusAddr20 && sorted[i].MBSeq == sorted[i-1].MBSeq {
			return MSTNode2D{}, nil, fmt.Errorf("%w: nexus=%x mb_seq=%d", ErrDuplicateShardMicrobatch, sorted[i].NexusAddr20, sorted[i].MBSeq)
		}
	}
	leaves := make([]MSTLeaf2D, len(sorted))
	for i, sh := range sorted {
		if sh.LeafCount == 0 && (sh.MSTRoot.FeeMicro > 0 || sh.MSTRoot.AuditWorkTokens > 0) {
			return MSTNode2D{}, nil, fmt.Errorf("shard nexus=%x mb_seq=%d has zero leaves with non-zero mst sums", sh.NexusAddr20, sh.MBSeq)
		}
		leaves[i] = sh.ToGlobalMSTLeaf()
	}
	root, err := BuildMST2D(DomainGlobalMicrobatchV1, leaves)
	if err != nil {
		return MSTNode2D{}, nil, err
	}
	return root, sorted, nil
}

// ValidateShardEscapeHatchBundle validates a direct-Nexus MsgAnchorShardMicrobatchRange
// bundle (1..4 consecutive 2s microbatches) with idempotent deduplication of already-anchored prefixes.
func ValidateShardEscapeHatchBundle(chainID string, nexusPubCompressed []byte, lastAnchoredMBSeq uint64, lastChainAcc [32]byte, headers []ShardMicrobatchHeader) ([]ShardMicrobatchHeader, [32]byte, error) {
	if strings.TrimSpace(chainID) == "" {
		return nil, [32]byte{}, fmt.Errorf("escape hatch bundle requires non-empty chain_id")
	}
	if len(headers) == 0 || len(headers) > MaxBundledShardMicrobatches {
		return nil, [32]byte{}, fmt.Errorf("escape hatch bundle count %d outside [1,%d]", len(headers), MaxBundledShardMicrobatches)
	}
	expectedAddr20, err := PubkeyToAddr20(nexusPubCompressed)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("invalid nexus pubkey: %w", err)
	}
	var toApply []ShardMicrobatchHeader
	curSeq := lastAnchoredMBSeq
	curAcc := lastChainAcc
	for i, hdr := range headers {
		if hdr.NexusAddr20 != expectedAddr20 {
			return nil, [32]byte{}, fmt.Errorf("%w: header mb_seq=%d nexus_addr20=%x signer_addr20=%x", ErrShardSignerMismatch, hdr.MBSeq, hdr.NexusAddr20, expectedAddr20)
		}
		if err := validateMST2DDimensions(hdr.MSTRoot.FeeMicro, hdr.MSTRoot.AuditWorkTokens); err != nil {
			return nil, [32]byte{}, fmt.Errorf("header mb_seq=%d: %w", hdr.MBSeq, err)
		}
		if hdr.LeafCount == 0 && (hdr.MSTRoot.FeeMicro > 0 || hdr.MSTRoot.AuditWorkTokens > 0) {
			return nil, [32]byte{}, fmt.Errorf("header mb_seq=%d has zero leaves with non-zero mst sums", hdr.MBSeq)
		}
		if hdr.MBSeq == 0 {
			return nil, [32]byte{}, fmt.Errorf("header at index %d has invalid mb_seq 0", i)
		}
		if i > 0 {
			if hdr.MBSeq != headers[i-1].MBSeq+1 {
				return nil, [32]byte{}, fmt.Errorf("bundle headers not strictly consecutive at index %d", i)
			}
			if hdr.PrevChainAcc != headers[i-1].ChainAcc {
				return nil, [32]byte{}, fmt.Errorf("bundle intra-range prev_chain_acc mismatch at mb_seq=%d", hdr.MBSeq)
			}
		}
		if hdr.ChainAcc != AdvanceChainAcc(hdr.PrevChainAcc, hdr.MBSeq, hdr.MSTRoot) {
			return nil, [32]byte{}, fmt.Errorf("header mb_seq=%d chain_acc integrity check failed", hdr.MBSeq)
		}
		d := hdr.SigningDigest(chainID)
		if err := VerifyDigestSignature(nexusPubCompressed, d[:], hdr.NexusSig[:]); err != nil {
			return nil, [32]byte{}, fmt.Errorf("header mb_seq=%d bad signature: %w", hdr.MBSeq, err)
		}
		if hdr.MBSeq <= curSeq {
			if hdr.MBSeq == curSeq && hdr.ChainAcc != curAcc {
				return nil, [32]byte{}, fmt.Errorf("header mb_seq=%d equivocating chain_acc against anchored cursor", hdr.MBSeq)
			}
			// Idempotent overlap with a late GlobalMicrobatchAnchor: skip already-anchored prefix.
			continue
		}
		if err := hdr.ValidateContinuity(curSeq, curAcc); err != nil {
			return nil, [32]byte{}, err
		}
		curSeq = hdr.MBSeq
		curAcc = hdr.ChainAcc
		toApply = append(toApply, hdr)
	}
	return toApply, curAcc, nil
}

// CanExpireOnChainHalt permits zero-fault bidirectional EXPIRED_CHAIN_HALT refunds
// strictly when CometBFT consensus timestamps prove a true chain halt > 20s.
func CanExpireOnChainHalt(prevBlockUnixMs, currentBlockUnixMs int64) bool {
	return currentBlockUnixMs > prevBlockUnixMs && (currentBlockUnixMs-prevBlockUnixMs) > ChainHaltThresholdMs
}

// ============================================================================
// 5. H+2 Joint 5-Party VRF Draw + Key-Committing AEAD + 96B Chaum-Pedersen DLEQ
// ============================================================================

// JointFivePartySelection holds the H+2 simultaneously drawn staked Primary/Backup
// Provers {P1, P2} and 3-Verifier Panel {V1, V2, V3}.
type JointFivePartySelection struct {
	PrimaryProver uint32
	BackupProver  uint32
	Verifiers     [3]uint32
}

func (s JointFivePartySelection) Slots() [FivePartyCount]uint32 {
	return [FivePartyCount]uint32{
		s.PrimaryProver,
		s.BackupProver,
		s.Verifiers[0],
		s.Verifiers[1],
		s.Verifiers[2],
	}
}

// OperatorWeightedMember associates a weighted VRF draw slot with a canonical operator identity.
type OperatorWeightedMember struct {
	Slot     uint32
	Weight   uint64
	Operator string
}

// DrawJointFiveParty draws {P1, P2} from proverPool and {V1, V2, V3} from verifierPool
// at height H+2 without replacement, excluding the Worker's own slot AND guaranteeing
// that neither drawn Prover slot {P1, P2} can ever also appear among the 3 Panel Verifiers {V1, V2, V3}.
func DrawJointFiveParty(chainID string, beaconHPlus2 [32]byte, segmentDigest [32]byte, workerSlot *uint32, proverPool []WeightedMember, verifierPool []WeightedMember) (JointFivePartySelection, error) {
	if strings.TrimSpace(chainID) == "" {
		return JointFivePartySelection{}, fmt.Errorf("five-party draw requires non-empty chain_id")
	}
	var zero [32]byte
	if beaconHPlus2 == zero {
		return JointFivePartySelection{}, fmt.Errorf("five-party draw requires non-zero H+2 beacon")
	}
	filterSelf := func(in []WeightedMember) []WeightedMember {
		if workerSlot == nil {
			return append([]WeightedMember(nil), in...)
		}
		out := make([]WeightedMember, 0, len(in))
		for _, m := range in {
			if m.Slot != *workerSlot {
				out = append(out, m)
			}
		}
		return out
	}
	pPool := filterSelf(proverPool)
	vPool := filterSelf(verifierPool)
	if len(pPool) < 2 {
		return JointFivePartySelection{}, fmt.Errorf("insufficient staked provers: have %d need >= 2", len(pPool))
	}

	proverSeed := HashFields(DomainJointFivePartyDrawV1, []byte(chainID), []byte("PROVERS"), beaconHPlus2[:], segmentDigest[:])
	proverOrder, err := DrawOrder(chainID, proverSeed, pPool, 1024)
	if err != nil {
		return JointFivePartySelection{}, fmt.Errorf("prover draw: %w", err)
	}
	primaryProver := proverOrder[0]
	backupProver := proverOrder[1]

	// Exclude drawn {P1, P2} slots from the Panel Verifier pool so no Prover can also sit on {V1, V2, V3}.
	vPoolDistinct := make([]WeightedMember, 0, len(vPool))
	for _, m := range vPool {
		if m.Slot != primaryProver && m.Slot != backupProver {
			vPoolDistinct = append(vPoolDistinct, m)
		}
	}
	if len(vPoolDistinct) < 3 {
		return JointFivePartySelection{}, fmt.Errorf("insufficient distinct panel verifiers after excluding drawn provers: have %d need >= 3", len(vPoolDistinct))
	}

	panelSeed := HashFields(DomainJointFivePartyDrawV1, []byte(chainID), []byte("PANEL"), beaconHPlus2[:], segmentDigest[:])
	panelOrder, err := DrawOrder(chainID, panelSeed, vPoolDistinct, 1024)
	if err != nil {
		return JointFivePartySelection{}, fmt.Errorf("panel draw: %w", err)
	}

	return JointFivePartySelection{
		PrimaryProver: primaryProver,
		BackupProver:  backupProver,
		Verifiers:     [3]uint32{panelOrder[0], panelOrder[1], panelOrder[2]},
	}, nil
}

// DrawJointFivePartyDistinctOperators draws {P1, P2, V1, V2, V3} while enforcing distinct
// canonical operator addresses across the Worker, Primary/Backup Provers, and all 3 Panel Verifiers
// even when proverPool and verifierPool use independent slot numbering spaces.
func DrawJointFivePartyDistinctOperators(
	chainID string,
	beaconHPlus2 [32]byte,
	segmentDigest [32]byte,
	workerOperator string,
	proverPool []OperatorWeightedMember,
	verifierPool []OperatorWeightedMember,
) (JointFivePartySelection, error) {
	if strings.TrimSpace(chainID) == "" {
		return JointFivePartySelection{}, fmt.Errorf("five-party draw requires non-empty chain_id")
	}
	var zero [32]byte
	if beaconHPlus2 == zero {
		return JointFivePartySelection{}, fmt.Errorf("five-party draw requires non-zero H+2 beacon")
	}
	seenProverOps := make(map[string]bool, len(proverPool))
	proverOpBySlot := make(map[uint32]string, len(proverPool))
	pPool := make([]WeightedMember, 0, len(proverPool))
	for _, m := range proverPool {
		if m.Operator == "" || m.Operator == workerOperator || seenProverOps[m.Operator] {
			continue
		}
		seenProverOps[m.Operator] = true
		proverOpBySlot[m.Slot] = m.Operator
		pPool = append(pPool, WeightedMember{Slot: m.Slot, Weight: m.Weight})
	}
	if len(pPool) < 2 {
		return JointFivePartySelection{}, fmt.Errorf("insufficient distinct staked prover operators: have %d need >= 2", len(pPool))
	}
	proverSeed := HashFields(DomainJointFivePartyDrawV1, []byte(chainID), []byte("PROVERS"), beaconHPlus2[:], segmentDigest[:])
	proverOrder, err := DrawOrder(chainID, proverSeed, pPool, 1024)
	if err != nil {
		return JointFivePartySelection{}, fmt.Errorf("prover draw: %w", err)
	}
	p1Slot, p2Slot := proverOrder[0], proverOrder[1]
	p1Op, p2Op := proverOpBySlot[p1Slot], proverOpBySlot[p2Slot]

	seenVerifierOps := make(map[string]bool, len(verifierPool))
	vPool := make([]WeightedMember, 0, len(verifierPool))
	for _, m := range verifierPool {
		if m.Operator == "" || m.Operator == workerOperator || m.Operator == p1Op || m.Operator == p2Op || seenVerifierOps[m.Operator] {
			continue
		}
		if m.Slot == p1Slot || m.Slot == p2Slot {
			continue
		}
		seenVerifierOps[m.Operator] = true
		vPool = append(vPool, WeightedMember{Slot: m.Slot, Weight: m.Weight})
	}
	if len(vPool) < 3 {
		return JointFivePartySelection{}, fmt.Errorf("insufficient distinct panel verifier operators: have %d need >= 3", len(vPool))
	}
	panelSeed := HashFields(DomainJointFivePartyDrawV1, []byte(chainID), []byte("PANEL"), beaconHPlus2[:], segmentDigest[:])
	panelOrder, err := DrawOrder(chainID, panelSeed, vPool, 1024)
	if err != nil {
		return JointFivePartySelection{}, fmt.Errorf("panel draw: %w", err)
	}
	return JointFivePartySelection{
		PrimaryProver: p1Slot,
		BackupProver:  p2Slot,
		Verifiers:     [3]uint32{panelOrder[0], panelOrder[1], panelOrder[2]},
	}, nil
}

// ComputeKeyCommittingTag computes KC_tag = BLAKE3_keyed(CEK, "TRUEOPEN_KC_V1" || sha256(ciphertext)).
func ComputeKeyCommittingTag(cek [32]byte, ciphertext []byte) [32]byte {
	cHash := sha256.Sum256(ciphertext)
	msg := make([]byte, 0, len(DomainKeyCommittingTagV1)+32)
	msg = append(msg, []byte(DomainKeyCommittingTagV1)...)
	msg = append(msg, cHash[:]...)
	return BLAKE3Keyed(cek, msg)
}

func deriveHKDFBytes(secret []byte, info []byte, length int) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, nil, info)
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// DerivePartyEphemeralKey deterministically derives sk_eph_i = HKDF(CEK, "HPKE_EPH" || byte(partyIdx))
// as a valid non-zero secp256k1 private key.
func DerivePartyEphemeralKey(cek [32]byte, partyIdx int) (*secp256k1.PrivateKey, error) {
	if partyIdx < 0 || partyIdx >= FivePartyCount {
		return nil, fmt.Errorf("invalid five-party recipient index %d", partyIdx)
	}
	for counter := byte(0); counter < 255; counter++ {
		info := append([]byte(DomainHPKEEphemeralV1), byte(partyIdx), counter)
		raw, err := deriveHKDFBytes(cek[:], info, 32)
		if err != nil {
			return nil, err
		}
		var scalar secp256k1.ModNScalar
		overflow := scalar.SetByteSlice(raw)
		if !overflow && !scalar.IsZero() {
			return secp256k1.NewPrivateKey(&scalar), nil
		}
	}
	return nil, fmt.Errorf("failed to derive non-zero ephemeral scalar")
}

func scalarMultPoint(scalar *secp256k1.ModNScalar, base *secp256k1.PublicKey) (*secp256k1.PublicKey, error) {
	var baseJ, resJ secp256k1.JacobianPoint
	base.AsJacobian(&baseJ)
	secp256k1.ScalarMultNonConst(scalar, &baseJ, &resJ)
	resJ.ToAffine()
	if (resJ.X.IsZero() && resJ.Y.IsZero()) || resJ.Z.IsZero() {
		return nil, fmt.Errorf("ecdh point at infinity")
	}
	return secp256k1.NewPublicKey(&resJ.X, &resJ.Y), nil
}

func derivePartyWrapPad(sharedPoint *secp256k1.PublicKey, ephPubCompressed, recipientPubCompressed []byte, partyIdx int) ([32]byte, error) {
	var out [32]byte
	sharedCompressed := sharedPoint.SerializeCompressed()
	info := make([]byte, 0, len(DomainHPKEWrapV1)+33+33+1)
	info = append(info, []byte(DomainHPKEWrapV1)...)
	info = append(info, ephPubCompressed...)
	info = append(info, recipientPubCompressed...)
	info = append(info, byte(partyIdx))
	raw, err := deriveHKDFBytes(sharedCompressed, info, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}

// RecipientWrappedKey holds one recipient's deterministic ephemeral public key and wrapped CEK.
type RecipientWrappedKey struct {
	EphemeralPubKey [33]byte
	WrappedCEK      [32]byte
}

// KeyCommittingOpeningEnvelope encapsulates one symmetric ChaCha20-Poly1305 ciphertext
// with a BLAKE3 key-commitment tag (KC_tag) and 5 deterministic HPKE wraps for {P1, P2, V1, V2, V3}.
type KeyCommittingOpeningEnvelope struct {
	SegmentDigest    [32]byte
	KCTag            [32]byte
	CiphertextSHA256 [32]byte
	Recipients       [FivePartyCount]RecipientWrappedKey
	Ciphertext       []byte
}

// EncryptSegmentOpeningKCAEAD encrypts a segment opening under (cek, segmentDigest) using V2
// domain separation (DomainKCAEADKeyV2 / DomainKCAEADNonceV2), cryptographically binding
// segmentDigest into the derived ChaCha20-Poly1305 key, 96-bit nonce, and associated data so
// key+nonce reuse is impossible across distinct segments even if cek were reused.
func EncryptSegmentOpeningKCAEAD(cek [32]byte, segmentDigest [32]byte, plaintext []byte) ([]byte, error) {
	keyInfo := make([]byte, 0, len(DomainKCAEADKeyV2)+32)
	keyInfo = append(keyInfo, []byte(DomainKCAEADKeyV2)...)
	keyInfo = append(keyInfo, segmentDigest[:]...)
	aeadKey, err := deriveHKDFBytes(cek[:], keyInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	nonceInfo := make([]byte, 0, len(DomainKCAEADNonceV2)+32)
	nonceInfo = append(nonceInfo, []byte(DomainKCAEADNonceV2)...)
	nonceInfo = append(nonceInfo, segmentDigest[:]...)
	nonce, err := deriveHKDFBytes(cek[:], nonceInfo, chacha20poly1305.NonceSize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(aeadKey)
	if err != nil {
		return nil, err
	}
	ad := make([]byte, 0, len(DomainKeyCommittingAD)+32)
	ad = append(ad, []byte(DomainKeyCommittingAD)...)
	ad = append(ad, segmentDigest[:]...)
	return aead.Seal(nil, nonce, plaintext, ad), nil
}

// DecryptSegmentOpeningKCAEAD decrypts and authenticates a segment opening ciphertext using V2
// domain separation (DomainKCAEADKeyV2 / DomainKCAEADNonceV2) and segmentDigest-bound associated data.
func DecryptSegmentOpeningKCAEAD(cek [32]byte, segmentDigest [32]byte, ciphertext []byte) ([]byte, error) {
	keyInfo := make([]byte, 0, len(DomainKCAEADKeyV2)+32)
	keyInfo = append(keyInfo, []byte(DomainKCAEADKeyV2)...)
	keyInfo = append(keyInfo, segmentDigest[:]...)
	aeadKey, err := deriveHKDFBytes(cek[:], keyInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	nonceInfo := make([]byte, 0, len(DomainKCAEADNonceV2)+32)
	nonceInfo = append(nonceInfo, []byte(DomainKCAEADNonceV2)...)
	nonceInfo = append(nonceInfo, segmentDigest[:]...)
	nonce, err := deriveHKDFBytes(cek[:], nonceInfo, chacha20poly1305.NonceSize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(aeadKey)
	if err != nil {
		return nil, err
	}
	ad := make([]byte, 0, len(DomainKeyCommittingAD)+32)
	ad = append(ad, []byte(DomainKeyCommittingAD)...)
	ad = append(ad, segmentDigest[:]...)
	return aead.Open(nil, nonce, ciphertext, ad)
}

func encryptWithCEK(cek [32]byte, segmentDigest [32]byte, plaintext []byte) ([]byte, error) {
	return EncryptSegmentOpeningKCAEAD(cek, segmentDigest, plaintext)
}

func decryptWithCEK(cek [32]byte, segmentDigest [32]byte, ciphertext []byte) ([]byte, error) {
	return DecryptSegmentOpeningKCAEAD(cek, segmentDigest, ciphertext)
}

// VerifyEncryptedShareBundle validates exact (index, count) bounds and pairwise ephemeral key
// uniqueness across a 5-party encrypted key-share bundle.
func VerifyEncryptedShareBundle(shares []RecipientWrappedKey, index, count int) error {
	if count != FivePartyCount || len(shares) != count {
		return fmt.Errorf("encrypted share bundle count %d (len=%d) must equal %d", count, len(shares), FivePartyCount)
	}
	if index < 0 || index >= count {
		return fmt.Errorf("encrypted share index %d outside [0, %d)", index, count)
	}
	seenEph := make(map[[33]byte]int, count)
	for i, s := range shares {
		if s.EphemeralPubKey[0] != 0x02 && s.EphemeralPubKey[0] != 0x03 {
			return fmt.Errorf("share[%d] ephemeral pubkey is not compressed secp256k1", i)
		}
		if _, err := secp256k1.ParsePubKey(s.EphemeralPubKey[:]); err != nil {
			return fmt.Errorf("share[%d] invalid ephemeral curve point: %w", i, err)
		}
		if prev, dup := seenEph[s.EphemeralPubKey]; dup {
			return fmt.Errorf("duplicate ephemeral pubkey across share[%d] and share[%d]", prev, i)
		}
		seenEph[s.EphemeralPubKey] = i
	}
	return nil
}

// SealKeyCommittingOpening encrypts plaintext once under CEK, computes KC_tag,
// and deterministically wraps CEK to {P1, P2, V1, V2, V3}.
func SealKeyCommittingOpening(cek [32]byte, segmentDigest [32]byte, recipientPubs [FivePartyCount][]byte, plaintext []byte) (KeyCommittingOpeningEnvelope, error) {
	var env KeyCommittingOpeningEnvelope
	ct, err := encryptWithCEK(cek, segmentDigest, plaintext)
	if err != nil {
		return env, err
	}
	env.SegmentDigest = segmentDigest
	env.Ciphertext = ct
	env.CiphertextSHA256 = sha256.Sum256(ct)
	env.KCTag = ComputeKeyCommittingTag(cek, ct)

	for i := 0; i < FivePartyCount; i++ {
		if len(recipientPubs[i]) != 33 {
			return env, fmt.Errorf("recipient %d public key must be 33-byte compressed secp256k1", i)
		}
		pk, err := secp256k1.ParsePubKey(recipientPubs[i])
		if err != nil {
			return env, fmt.Errorf("recipient %d parse pubkey: %w", i, err)
		}
		ephPriv, err := DerivePartyEphemeralKey(cek, i)
		if err != nil {
			return env, err
		}
		ephPubBytes := ephPriv.PubKey().SerializeCompressed()
		sharedPt, err := scalarMultPoint(&ephPriv.Key, pk)
		if err != nil {
			return env, err
		}
		pad, err := derivePartyWrapPad(sharedPt, ephPubBytes, recipientPubs[i], i)
		if err != nil {
			return env, err
		}
		copy(env.Recipients[i].EphemeralPubKey[:], ephPubBytes)
		for b := 0; b < 32; b++ {
			env.Recipients[i].WrappedCEK[b] = cek[b] ^ pad[b]
		}
	}
	return env, nil
}

func unwrapCandidateCEK(sharedPt *secp256k1.PublicKey, wrap RecipientWrappedKey, recipientPubCompressed []byte, partyIdx int) ([32]byte, error) {
	var cek [32]byte
	pad, err := derivePartyWrapPad(sharedPt, wrap.EphemeralPubKey[:], recipientPubCompressed, partyIdx)
	if err != nil {
		return cek, err
	}
	for b := 0; b < 32; b++ {
		cek[b] = wrap.WrappedCEK[b] ^ pad[b]
	}
	return cek, nil
}

// ValidateCandidateCEK verifies that candidateCEK matches KC_tag, reproduces the
// recipient's deterministic ephemeral public key R_i, and authenticates ciphertext.
func ValidateCandidateCEK(candidateCEK [32]byte, env KeyCommittingOpeningEnvelope, partyIdx int) ([]byte, error) {
	if sha256.Sum256(env.Ciphertext) != env.CiphertextSHA256 {
		return nil, fmt.Errorf("ciphertext sha256 mismatch")
	}
	if ComputeKeyCommittingTag(candidateCEK, env.Ciphertext) != env.KCTag {
		return nil, fmt.Errorf("kc_tag mismatch")
	}
	ephPriv, err := DerivePartyEphemeralKey(candidateCEK, partyIdx)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(ephPriv.PubKey().SerializeCompressed(), env.Recipients[partyIdx].EphemeralPubKey[:]) {
		return nil, fmt.Errorf("deterministic ephemeral pubkey mismatch")
	}
	pt, err := decryptWithCEK(candidateCEK, env.SegmentDigest, env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("aead authentication failed: %w", err)
	}
	return pt, nil
}

// OpenKeyCommittingOpening decrypts and verifies KC_tag + deterministic HPKE binding for partyIdx.
func OpenKeyCommittingOpening(env KeyCommittingOpeningEnvelope, partyIdx int, recipientPriv *secp256k1.PrivateKey) ([]byte, [32]byte, error) {
	if partyIdx < 0 || partyIdx >= FivePartyCount || recipientPriv == nil {
		return nil, [32]byte{}, fmt.Errorf("invalid recipient index or key")
	}
	ephPub, err := secp256k1.ParsePubKey(env.Recipients[partyIdx].EphemeralPubKey[:])
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("parse ephemeral pubkey: %w", err)
	}
	sharedPt, err := scalarMultPoint(&recipientPriv.Key, ephPub)
	if err != nil {
		return nil, [32]byte{}, err
	}
	cek, err := unwrapCandidateCEK(sharedPt, env.Recipients[partyIdx], recipientPriv.PubKey().SerializeCompressed(), partyIdx)
	if err != nil {
		return nil, [32]byte{}, err
	}
	pt, err := ValidateCandidateCEK(cek, env, partyIdx)
	if err != nil {
		return nil, cek, err
	}
	return pt, cek, nil
}

// secp256k1GeneratorCompressed is the canonical 33-byte compressed secp256k1 base point G.
var secp256k1GeneratorCompressed = func() []byte {
	var one secp256k1.ModNScalar
	one.SetInt(1)
	return secp256k1.NewPrivateKey(&one).PubKey().SerializeCompressed()
}()

// computeDLEQChallenge255 computes the 255-bit Fiat-Shamir challenge (high bit cleared
// so bit 7 of byte 32 in the 96-byte wire format carries SharedPoint's Y parity),
// cryptographically binding the transcript domain, curve generator G, segmentDigest,
// partyIdx, and (recipientPub, ephPub, sharedPt, a1, a2) so proofs cannot be replayed
// across segments, party slots, or recipient public keys.
func computeDLEQChallenge255(
	segmentDigest [32]byte,
	partyIdx int,
	recipientPub, ephPub, sharedPt, a1, a2 *secp256k1.PublicKey,
) [32]byte {
	d := HashFields(
		DomainDLEQProofV2,
		secp256k1GeneratorCompressed,
		segmentDigest[:],
		[]byte{byte(partyIdx)},
		recipientPub.SerializeCompressed(),
		ephPub.SerializeCompressed(),
		sharedPt.SerializeCompressed(),
		a1.SerializeCompressed(),
		a2.SerializeCompressed(),
	)
	d[0] &= 0x7f
	return d
}

// ProveDLEQDecryptionFault generates the exact 96-byte non-interactive Chaum-Pedersen
// DLEQ zero-knowledge proof pi_DLEQ proving S_i = sk_i * R_i without revealing sk_i,
// strictly when the Worker's envelope fails KC_tag, deterministic R_i, or AEAD decryption.
//
// 96-byte wire layout:
//   - [0..31]  : S_i.X (32-byte big-endian field element)
//   - [32]     : bit 7 = S_i.Y odd parity (1 if odd, 0 if even); bits 6..0 = challenge[0]
//   - [33..63] : challenge[1..31] (255-bit Fiat-Shamir challenge c)
//   - [64..95] : response scalar z = (k + c * sk_i) mod n
func ProveDLEQDecryptionFault(env KeyCommittingOpeningEnvelope, partyIdx int, recipientPriv *secp256k1.PrivateKey) ([DLEQFaultProofWireSize]byte, error) {
	var proof [DLEQFaultProofWireSize]byte
	if partyIdx < 0 || partyIdx >= FivePartyCount || recipientPriv == nil {
		return proof, fmt.Errorf("invalid recipient index or private key")
	}
	if sha256.Sum256(env.Ciphertext) != env.CiphertextSHA256 {
		return proof, fmt.Errorf("%w: ciphertext sha256 does not match committed CiphertextSHA256", ErrDLEQInvalid)
	}
	ephPub, err := secp256k1.ParsePubKey(env.Recipients[partyIdx].EphemeralPubKey[:])
	if err != nil {
		return proof, fmt.Errorf("malformed ephemeral key: %w", err)
	}
	sharedPt, err := scalarMultPoint(&recipientPriv.Key, ephPub)
	if err != nil {
		return proof, err
	}
	recipientPub := recipientPriv.PubKey()
	candidateCEK, err := unwrapCandidateCEK(sharedPt, env.Recipients[partyIdx], recipientPub.SerializeCompressed(), partyIdx)
	if err != nil {
		return proof, err
	}
	if _, validErr := ValidateCandidateCEK(candidateCEK, env, partyIdx); validErr == nil {
		// Honest Worker envelope: impossible to generate a valid fault proof!
		return proof, ErrNoDecryptionFault
	}

	// Deterministic RFC6979-style hedged nonce k bound to the full challenge transcript
	// (G, segmentDigest, partyIdx, ephPub, recipientPub) so k can never be reused across
	// distinct Fiat-Shamir challenges.
	skBytes := recipientPriv.Serialize()
	var kScalar secp256k1.ModNScalar
	for ctr := byte(0); ctr < 255; ctr++ {
		info := make([]byte, 0, 160)
		info = append(info, []byte("TRUEOPEN_DLEQ_NONCE_V1")...)
		info = append(info, secp256k1GeneratorCompressed...)
		info = append(info, env.SegmentDigest[:]...)
		info = append(info, byte(partyIdx))
		info = append(info, ephPub.SerializeCompressed()...)
		info = append(info, recipientPub.SerializeCompressed()...)
		info = append(info, ctr)
		rawK, err := deriveHKDFBytes(skBytes, info, 32)
		if err != nil {
			return proof, err
		}
		if overflow := kScalar.SetByteSlice(rawK); !overflow && !kScalar.IsZero() {
			break
		}
	}
	if kScalar.IsZero() {
		return proof, fmt.Errorf("failed to derive dleq nonce")
	}

	a1 := secp256k1.NewPrivateKey(&kScalar).PubKey() // A1 = k * G
	a2, err := scalarMultPoint(&kScalar, ephPub)     // A2 = k * R_i
	if err != nil {
		return proof, err
	}

	chalBytes := computeDLEQChallenge255(
		env.SegmentDigest,
		partyIdx,
		recipientPub,
		ephPub,
		sharedPt,
		a1,
		a2,
	)
	var cScalar secp256k1.ModNScalar
	cScalar.SetByteSlice(chalBytes[:])

	// z = k + c * sk_i (mod n)
	var zScalar secp256k1.ModNScalar
	zScalar.Set(&cScalar)
	zScalar.Mul(&recipientPriv.Key)
	zScalar.Add(&kScalar)

	sharedComp := sharedPt.SerializeCompressed() // 33 bytes: 0x02 (even) or 0x03 (odd) || X[32]
	copy(proof[0:32], sharedComp[1:33])
	copy(proof[32:64], chalBytes[:])
	if sharedComp[0] == 0x03 {
		proof[32] |= 0x80
	}
	zBytes := zScalar.Bytes()
	copy(proof[64:96], zBytes[:])
	return proof, nil
}

// VerifyDLEQDecryptionFault objectively verifies a 96-byte Chaum-Pedersen DLEQ
// decryption fault proof against the recipient's registered public key and the Worker's
// KeyCommittingOpeningEnvelope. Returns nil iff:
//  1. pi_DLEQ proves S_i = sk_i * R_i in zero knowledge; AND
//  2. The uniquely determined candidate CEK' fails KC_tag, deterministic R_i, or AEAD!
//
// An honest Worker's envelope can NEVER pass step 2 (0% false-positive slash).
func VerifyDLEQDecryptionFault(env KeyCommittingOpeningEnvelope, partyIdx int, recipientPubCompressed []byte, proof [DLEQFaultProofWireSize]byte) error {
	if partyIdx < 0 || partyIdx >= FivePartyCount {
		return fmt.Errorf("%w: invalid party index %d", ErrDLEQInvalid, partyIdx)
	}
	// [W-7] Strictly recompute and verify sha256(ciphertext) == committed CiphertextSHA256
	// up front so caller-corrupted ciphertext bytes can NEVER frame an honest Worker!
	if sha256.Sum256(env.Ciphertext) != env.CiphertextSHA256 {
		return fmt.Errorf("%w: ciphertext sha256 mismatch against committed CiphertextSHA256", ErrDLEQInvalid)
	}
	if len(recipientPubCompressed) != 33 {
		return fmt.Errorf("%w: recipient pubkey must be 33 bytes", ErrDLEQInvalid)
	}
	recipientPub, err := secp256k1.ParsePubKey(recipientPubCompressed)
	if err != nil {
		return fmt.Errorf("%w: parse recipient pubkey: %v", ErrDLEQInvalid, err)
	}
	ephPub, err := secp256k1.ParsePubKey(env.Recipients[partyIdx].EphemeralPubKey[:])
	if err != nil {
		// If Worker committed an unparseable ephemeral pubkey, that itself is an objective Worker framing fault,
		// provided proof isn't needed; here require valid curve point for DLEQ verification.
		return fmt.Errorf("%w: parse ephemeral pubkey: %v", ErrDLEQInvalid, err)
	}

	var sharedComp [33]byte
	if (proof[32] & 0x80) != 0 {
		sharedComp[0] = 0x03
	} else {
		sharedComp[0] = 0x02
	}
	copy(sharedComp[1:33], proof[0:32])
	sharedPt, err := secp256k1.ParsePubKey(sharedComp[:])
	if err != nil {
		return fmt.Errorf("%w: invalid shared curve point: %v", ErrDLEQInvalid, err)
	}

	var chalBytes [32]byte
	copy(chalBytes[:], proof[32:64])
	chalBytes[0] &= 0x7f
	var cScalar, zScalar secp256k1.ModNScalar
	if overflow := cScalar.SetByteSlice(chalBytes[:]); overflow {
		return fmt.Errorf("%w: challenge scalar overflow", ErrDLEQInvalid)
	}
	if overflow := zScalar.SetByteSlice(proof[64:96]); overflow || zScalar.IsZero() {
		return fmt.Errorf("%w: invalid response scalar z", ErrDLEQInvalid)
	}

	// Reconstruct A1 = z*G - c*PK_i and A2 = z*R_i - c*S_i
	var negC secp256k1.ModNScalar
	negC.Set(&cScalar)
	negC.Negate()

	var zGJ, pkJ, cPKJ, a1J secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(&zScalar, &zGJ)
	recipientPub.AsJacobian(&pkJ)
	secp256k1.ScalarMultNonConst(&negC, &pkJ, &cPKJ)
	secp256k1.AddNonConst(&zGJ, &cPKJ, &a1J)
	a1J.ToAffine()
	if (a1J.X.IsZero() && a1J.Y.IsZero()) || a1J.Z.IsZero() {
		return fmt.Errorf("%w: A1 at infinity", ErrDLEQInvalid)
	}
	a1 := secp256k1.NewPublicKey(&a1J.X, &a1J.Y)

	var rJ, sJ, zRJ, cSJ, a2J secp256k1.JacobianPoint
	ephPub.AsJacobian(&rJ)
	sharedPt.AsJacobian(&sJ)
	secp256k1.ScalarMultNonConst(&zScalar, &rJ, &zRJ)
	secp256k1.ScalarMultNonConst(&negC, &sJ, &cSJ)
	secp256k1.AddNonConst(&zRJ, &cSJ, &a2J)
	a2J.ToAffine()
	if (a2J.X.IsZero() && a2J.Y.IsZero()) || a2J.Z.IsZero() {
		return fmt.Errorf("%w: A2 at infinity", ErrDLEQInvalid)
	}
	a2 := secp256k1.NewPublicKey(&a2J.X, &a2J.Y)

	expectedChal := computeDLEQChallenge255(
		env.SegmentDigest,
		partyIdx,
		recipientPub,
		ephPub,
		sharedPt,
		a1,
		a2,
	)
	if expectedChal != chalBytes {
		return fmt.Errorf("%w: challenge mismatch", ErrDLEQInvalid)
	}

	// DLEQ is mathematically valid: sharedPt == sk_i * R_i!
	// Now verify that unwrapping with sharedPt objectively FAILS the Worker's envelope commitment.
	candidateCEK, err := unwrapCandidateCEK(sharedPt, env.Recipients[partyIdx], recipientPubCompressed, partyIdx)
	if err != nil {
		return err
	}
	if _, validErr := ValidateCandidateCEK(candidateCEK, env, partyIdx); validErr == nil {
		return ErrNoDecryptionFault
	}
	return nil
}

// PanelCustodyVote is one staked Panel Verifier's signature over an OpeningDAReceipt.
type PanelCustodyVote struct {
	VerifierIndex uint8 // 0, 1, or 2 within {V1, V2, V3}
	Signature     []byte
}

// OpeningDAReceipt discharges Worker timeout liability once >= 2/3 of the staked
// H+2 Panel {V1, V2, V3} sign custody of the encrypted opening blob.
type OpeningDAReceipt struct {
	ChainID          string
	TaskID           [32]byte
	SegmentDigest    [32]byte
	CiphertextSHA256 [32]byte
	KCTag            [32]byte
	Votes            []PanelCustodyVote
}

func (r OpeningDAReceipt) Digest() [32]byte {
	return HashFields(
		DomainOpeningDAReceiptV1,
		[]byte(r.ChainID),
		r.TaskID[:],
		r.SegmentDigest[:],
		r.CiphertextSHA256[:],
		r.KCTag[:],
	)
}

func (r OpeningDAReceipt) VerifyQuorum(panelPubKeys [3][]byte) error {
	if r.ChainID == "" {
		return fmt.Errorf("missing chain_id")
	}
	d := r.Digest()
	seen := [3]bool{}
	validCount := 0
	for _, vote := range r.Votes {
		if vote.VerifierIndex >= 3 || seen[vote.VerifierIndex] {
			continue
		}
		if err := VerifyDigestSignature(panelPubKeys[vote.VerifierIndex], d[:], vote.Signature); err != nil {
			return fmt.Errorf("panel verifier %d invalid signature: %w", vote.VerifierIndex, err)
		}
		seen[vote.VerifierIndex] = true
		validCount++
	}
	if validCount < 2 {
		return fmt.Errorf("opening DA receipt requires >= 2/3 staked panel signatures, got %d", validCount)
	}
	return nil
}

// ProverCustodyAck records an explicit Prover custody receipt required before ProverMissSlash applies.
type ProverCustodyAck struct {
	ChainID          string
	TaskID           [32]byte
	SegmentDigest    [32]byte
	CiphertextSHA256 [32]byte
	KCTag            [32]byte
	IsBackupProver   bool
	ProverSig        []byte
}

func (a ProverCustodyAck) Digest() [32]byte {
	return HashFields(
		DomainProverCustodyAckV1,
		[]byte(a.ChainID),
		a.TaskID[:],
		a.SegmentDigest[:],
		a.CiphertextSHA256[:],
		a.KCTag[:],
		boolByte(a.IsBackupProver),
	)
}

func (a ProverCustodyAck) Verify(proverPubCompressed []byte) error {
	d := a.Digest()
	return VerifyDigestSignature(proverPubCompressed, d[:], a.ProverSig)
}

// ============================================================================
// 6. Multimodal Homogeneous EnvClassID Panel & 3.5*W Deadline Scaling
// ============================================================================

// EnvClassMember binds a weighted verifier candidate slot to its hardware/software env_class_id.
type EnvClassMember struct {
	Slot       uint32
	Weight     uint64
	EnvClassID string
}

// FilterHomogeneousPanelPool restricts a multimodal verification candidate pool
// strictly to verifiers matching requiredEnvClassID, preserving ascending slot order.
func FilterHomogeneousPanelPool(pool []EnvClassMember, requiredEnvClassID string) []WeightedMember {
	out := make([]WeightedMember, 0, len(pool))
	for _, m := range pool {
		if m.Weight == 0 {
			continue
		}
		if requiredEnvClassID != "" && m.EnvClassID != requiredEnvClassID {
			continue
		}
		out = append(out, WeightedMember{Slot: m.Slot, Weight: m.Weight})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

// ComputeScaledVerifyDeadlineBlocksChecked computes max(baseBlocks, ceil(3.5 * baseBlocks * workUnits / baselineWorkUnits))
// using exact arbitrary-precision arithmetic, rejecting non-positive window durations (baseBlocks == 0 or
// baselineWorkUnits == 0 when workUnits > 0) and rejecting results exceeding MaxScaledVerifyDeadlineBlocks.
func ComputeScaledVerifyDeadlineBlocksChecked(baseBlocks uint32, workUnits, baselineWorkUnits uint64) (uint32, error) {
	if baseBlocks == 0 || baseBlocks > MaxScaledVerifyDeadlineBlocks {
		return 0, fmt.Errorf("%w: baseBlocks=%d must be in [1, %d]", ErrInvalidVerifyDeadlineWindow, baseBlocks, MaxScaledVerifyDeadlineBlocks)
	}
	if workUnits == 0 {
		return baseBlocks, nil
	}
	if baselineWorkUnits == 0 {
		return 0, fmt.Errorf("%w: baselineWorkUnits must be > 0", ErrInvalidVerifyDeadlineWindow)
	}
	num := new(big.Int).SetUint64(uint64(baseBlocks))
	num.Mul(num, new(big.Int).SetUint64(VerifyDeadlineScaleHalfBps))
	num.Mul(num, new(big.Int).SetUint64(workUnits))

	den := new(big.Int).SetUint64(baselineWorkUnits)
	den.Mul(den, big.NewInt(10))

	q, rem := new(big.Int).QuoRem(num, den, new(big.Int))
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsUint64() || q.Uint64() > uint64(MaxScaledVerifyDeadlineBlocks) {
		return 0, fmt.Errorf("%w: scaled deadline exceeds cap %d", ErrInvalidVerifyDeadlineWindow, MaxScaledVerifyDeadlineBlocks)
	}
	scaled := uint32(q.Uint64())
	if scaled < baseBlocks {
		return baseBlocks, nil
	}
	return scaled, nil
}

// ComputeScaledVerifyDeadlineBlocks computes max(baseBlocks, ceil(3.5 * baseBlocks * workUnits / baselineWorkUnits))
// capped safely at MaxScaledVerifyDeadlineBlocks (never returning math.MaxUint32 ~109-year deadlines!),
// while preserving df59314 consensus compatibility by normalizing baseBlocks == 0 to 1.
// Callers validating untrusted parameter proposals MUST use ComputeScaledVerifyDeadlineBlocksChecked,
// which strictly rejects baseBlocks == 0 with ErrInvalidVerifyDeadlineWindow.
func ComputeScaledVerifyDeadlineBlocks(baseBlocks uint32, workUnits, baselineWorkUnits uint64) uint32 {
	if baseBlocks == 0 {
		baseBlocks = 1
	}
	if baseBlocks >= MaxScaledVerifyDeadlineBlocks {
		return MaxScaledVerifyDeadlineBlocks
	}
	if workUnits == 0 || baselineWorkUnits == 0 {
		return baseBlocks
	}
	scaled, err := ComputeScaledVerifyDeadlineBlocksChecked(baseBlocks, workUnits, baselineWorkUnits)
	if err != nil {
		return MaxScaledVerifyDeadlineBlocks
	}
	return scaled
}

// ShouldVerifierHandraise enforces the 60% in-flight verification work-unit admission gate.
func ShouldVerifierHandraise(inFlightVerifyWorkUnits, candidateTaskVerifyWorkUnits, maxEpochVerifyCapacityUnits uint64) bool {
	if maxEpochVerifyCapacityUnits == 0 {
		return false
	}
	next, err := CheckedAddUint64(inFlightVerifyWorkUnits, candidateTaskVerifyWorkUnits)
	if err != nil {
		return false
	}
	// next / max <= 6000 / 10000  <=>  next * 10000 <= max * 6000
	lhsHi, lhsLo := bits.Mul64(next, 10_000)
	rhsHi, rhsLo := bits.Mul64(maxEpochVerifyCapacityUnits, VerifierInFlightCapBps)
	if lhsHi != rhsHi {
		return lhsHi < rhsHi
	}
	return lhsLo <= rhsLo
}

// ============================================================================
// 7. Honest Model Mapping Guard & Unified MediaCAS (TVP1 + TRUEOPEN_CAS_AUTH_V1)
// ============================================================================

var modelParamBPattern = regexp.MustCompile(`(?i)(?:^|[^0-9])([0-9]+(?:\.[0-9]+)?)b(?:[^a-z0-9]|$)`)

func extractParamBillions(name string) float64 {
	m := modelParamBPattern.FindStringSubmatch(name)
	if len(m) < 2 {
		return 0
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	return v
}

var lowBitQuantWordPattern = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(4bit|4-bit|w4a16|w4a8|q4)(?:[^a-z0-9]|$)`)

func isLowBitLossyQuant(lower string) bool {
	for _, tok := range []string{"nvfp4", "fp4", "int4", "awq", "gptq", "nf4", "q4_"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return lowBitQuantWordPattern.MatchString(lower)
}

// ValidateOperatorModelAliasSanityCheck is a local operator configuration self-check (lint)
// catching accidental model-name alias mismatches in operator YAML/JSON files (e.g. mapping a
// public *-FP8 / BF16 / FP16 label to a 4-bit label, or a 27B label to a 9B label).
// NOTE (W-4 / N-S5): Because a dishonest remote Worker can serve arbitrary weights behind
// `--served-model-name`, string inspection does NOT enforce model honesty; authoritative model
// enforcement relies exclusively on sampled audit commitments.
func ValidateOperatorModelAliasSanityCheck(publicModelID, backendModelID string) error {
	pub := strings.TrimSpace(publicModelID)
	back := strings.TrimSpace(backendModelID)
	if pub == "" || back == "" {
		return fmt.Errorf("empty model alias mapping (%q -> %q)", pub, back)
	}
	pubLower := strings.ToLower(pub)
	backLower := strings.ToLower(back)
	if (strings.Contains(pubLower, "fp8") || strings.Contains(pubLower, "bf16") || strings.Contains(pubLower, "fp16")) && !isLowBitLossyQuant(pubLower) {
		if isLowBitLossyQuant(backLower) {
			return fmt.Errorf("dishonest precision downgrade forbidden: %q -> %q", pub, back)
		}
	}
	pubB := extractParamBillions(pubLower)
	backB := extractParamBillions(backLower)
	if pubB > 0 && backB > 0 && backB+1e-6 < pubB {
		return fmt.Errorf("dishonest parameter downgrade forbidden: %q (%.1fB) -> %q (%.1fB)", pub, pubB, back, backB)
	}
	return nil
}

// ValidateHonestModelMapping is a deprecated alias for ValidateOperatorModelAliasSanityCheck
// retained for source compatibility; it performs only a local operator config sanity check.
func ValidateHonestModelMapping(publicModelID, backendModelID string) error {
	return ValidateOperatorModelAliasSanityCheck(publicModelID, backendModelID)
}

// Canonical MediaCAS private object protocol constants (shared across API :3110, Nexus, Cortex, and imgvid-check).
const (
	DomainCASParticipantAuthV1 = "TRUEOPEN_CAS_AUTH_V1"
	DomainCASParticipantAuthV2 = "TRUEOPEN_CAS_AUTH_V2"
	TVP1EnvelopeMagic          = "TVP1"
	TVP1AlgChaCha20Poly1305    = byte(1)
	TVP1AlgAES256GCM           = byte(2)

	CASRoleWinnerWorker  = "winner_worker"
	CASRolePanelVerifier = "panel_verifier"

	HeaderCASAuthVersion = "X-TrueOpen-Cas-Auth-Version"
	HeaderCASPubKey      = "X-TrueOpen-Cas-Pubkey"
	HeaderCASTaskID      = "X-TrueOpen-Cas-Task-Id"
	HeaderCASRole        = "X-TrueOpen-Cas-Role"
	HeaderCASTimestamp   = "X-TrueOpen-Cas-Timestamp"
	HeaderCASSignature   = "X-TrueOpen-Cas-Signature"

	CASAuthVersionV1 = "1"
	CASAuthVersionV2 = "2"

	// DefaultCASAuthMaxSkewSec (5m) and MaxCASAuthMaxSkewSec (15m) bound CASAuthV1/V2 timestamp skew.
	DefaultCASAuthMaxSkewSec uint64 = 300
	MaxCASAuthMaxSkewSec     uint64 = 900
)

// CASParticipantAuthDigest computes the canonical signing digest for private MediaCAS
// (cas/voice, cas/lora, cas/audio-in) reads by the WinnerWorker or H+2 3-Verifier Panel:
//
//	HashFields("TRUEOPEN_CAS_AUTH_V1", []byte(kind), objectPlainSHA256[:], taskID[:], []byte(role), Uint64(unixSec))
func CASParticipantAuthDigest(kind string, objectPlainSHA256 [32]byte, taskID [32]byte, role string, unixSec uint64) [32]byte {
	return HashFields(
		DomainCASParticipantAuthV1,
		[]byte(strings.ToLower(strings.TrimSpace(kind))),
		objectPlainSHA256[:],
		taskID[:],
		[]byte(strings.TrimSpace(role)),
		Uint64(unixSec),
	)
}

// SignCASParticipantAuth produces the 64-byte compact low-S secp256k1 signature over CASParticipantAuthDigest.
func SignCASParticipantAuth(priv *secp256k1.PrivateKey, kind string, objectPlainSHA256 [32]byte, taskID [32]byte, role string, unixSec uint64) []byte {
	return SignDigest(priv, CASParticipantAuthDigest(kind, objectPlainSHA256, taskID, role, unixSec))
}

// ValidateCASAuthTimestamp validates that unixSec is a positive int64-safe Unix timestamp
// within +/- maxSkewSec (clamped to [1, MaxCASAuthMaxSkewSec]) of nowUnixSec.
func ValidateCASAuthTimestamp(unixSec, nowUnixSec, maxSkewSec uint64) error {
	if unixSec == 0 || unixSec > math.MaxInt64 {
		return fmt.Errorf("invalid cas auth timestamp %d", unixSec)
	}
	if nowUnixSec == 0 || nowUnixSec > math.MaxInt64 {
		return fmt.Errorf("invalid reference clock timestamp %d", nowUnixSec)
	}
	if maxSkewSec == 0 {
		maxSkewSec = DefaultCASAuthMaxSkewSec
	}
	if maxSkewSec > MaxCASAuthMaxSkewSec {
		maxSkewSec = MaxCASAuthMaxSkewSec
	}
	var diff uint64
	if unixSec >= nowUnixSec {
		diff = unixSec - nowUnixSec
	} else {
		diff = nowUnixSec - unixSec
	}
	if diff > maxSkewSec {
		return fmt.Errorf("cas auth timestamp skew %ds exceeds max allowed %ds", diff, maxSkewSec)
	}
	return nil
}

// VerifyCASParticipantAuth verifies the 64-byte compact low-S signature over CASParticipantAuthDigest.
func VerifyCASParticipantAuth(pubCompressed []byte, kind string, objectPlainSHA256 [32]byte, taskID [32]byte, role string, unixSec uint64, sig []byte) error {
	if strings.TrimSpace(kind) == "" {
		return fmt.Errorf("cas kind must not be empty")
	}
	if role != CASRoleWinnerWorker && role != CASRolePanelVerifier {
		return fmt.Errorf("invalid cas role %q", role)
	}
	if unixSec == 0 || unixSec > math.MaxInt64 {
		return fmt.Errorf("invalid cas auth timestamp %d", unixSec)
	}
	d := CASParticipantAuthDigest(kind, objectPlainSHA256, taskID, role, unixSec)
	return VerifyDigestSignature(pubCompressed, d[:], sig)
}

// VerifyCASParticipantAuthAt verifies both bounded timestamp skew and the 64-byte compact low-S signature.
func VerifyCASParticipantAuthAt(pubCompressed []byte, kind string, objectPlainSHA256 [32]byte, taskID [32]byte, role string, unixSec, nowUnixSec, maxSkewSec uint64, sig []byte) error {
	if err := ValidateCASAuthTimestamp(unixSec, nowUnixSec, maxSkewSec); err != nil {
		return err
	}
	return VerifyCASParticipantAuth(pubCompressed, kind, objectPlainSHA256, taskID, role, unixSec, sig)
}

// CASParticipantAuthV2Digest computes the replay-hardened V2 signing digest for private MediaCAS
// reads, cryptographically binding chainID, targetHost, HTTP method, HTTP path, kind,
// objectPlainSHA256, taskID, role, 33-byte recipientCompressedPub, and unixSec.
func CASParticipantAuthV2Digest(
	chainID string,
	targetHost string,
	method string,
	path string,
	kind string,
	objectPlainSHA256 [32]byte,
	taskID [32]byte,
	role string,
	recipientCompressedPub []byte,
	unixSec uint64,
) [32]byte {
	return HashFields(
		DomainCASParticipantAuthV2,
		[]byte(strings.TrimSpace(chainID)),
		[]byte(strings.ToLower(strings.TrimSpace(targetHost))),
		[]byte(strings.ToUpper(strings.TrimSpace(method))),
		[]byte(strings.TrimSpace(path)),
		[]byte(kind),
		objectPlainSHA256[:],
		taskID[:],
		[]byte(role),
		recipientCompressedPub,
		Uint64(unixSec),
	)
}

func validateCASParticipantAuthV2Params(
	signerPubCompressed []byte,
	chainID string,
	targetHost string,
	method string,
	path string,
	kind string,
	role string,
	recipientCompressedPub []byte,
	unixSec uint64,
) error {
	if strings.TrimSpace(chainID) == "" {
		return fmt.Errorf("cas auth v2 chain_id must not be empty")
	}
	if strings.TrimSpace(targetHost) == "" {
		return fmt.Errorf("cas auth v2 target_host must not be empty")
	}
	if strings.TrimSpace(method) == "" {
		return fmt.Errorf("cas auth v2 http method must not be empty")
	}
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("cas auth v2 http path must not be empty")
	}
	if strings.TrimSpace(kind) == "" {
		return fmt.Errorf("cas auth v2 kind must not be empty")
	}
	if role != CASRoleWinnerWorker && role != CASRolePanelVerifier {
		return fmt.Errorf("invalid cas role %q", role)
	}
	if unixSec == 0 || unixSec > math.MaxInt64 {
		return fmt.Errorf("invalid cas auth timestamp %d", unixSec)
	}
	if len(recipientCompressedPub) != 33 || (recipientCompressedPub[0] != 0x02 && recipientCompressedPub[0] != 0x03) {
		return fmt.Errorf("cas auth v2 recipient pubkey must be 33-byte compressed secp256k1")
	}
	if _, err := secp256k1.ParsePubKey(recipientCompressedPub); err != nil {
		return fmt.Errorf("cas auth v2 invalid recipient pubkey: %w", err)
	}
	if len(signerPubCompressed) != 33 || !bytes.Equal(signerPubCompressed, recipientCompressedPub) {
		return fmt.Errorf("cas auth v2 recipient pubkey must match signer pubkey")
	}
	return nil
}

// SignCASParticipantAuthV2 validates all V2 request-binding fields (including 33-byte compressed
// recipientCompressedPub matching priv's public key) and returns the 64-byte compact low-S signature.
func SignCASParticipantAuthV2(
	priv *secp256k1.PrivateKey,
	chainID string,
	targetHost string,
	method string,
	path string,
	kind string,
	objectPlainSHA256 [32]byte,
	taskID [32]byte,
	role string,
	recipientCompressedPub []byte,
	unixSec uint64,
) ([64]byte, error) {
	var out [64]byte
	if priv == nil {
		return out, fmt.Errorf("cas auth v2 signer private key is nil")
	}
	signerPub := priv.PubKey().SerializeCompressed()
	if err := validateCASParticipantAuthV2Params(signerPub, chainID, targetHost, method, path, kind, role, recipientCompressedPub, unixSec); err != nil {
		return out, err
	}
	digest := CASParticipantAuthV2Digest(chainID, targetHost, method, path, kind, objectPlainSHA256, taskID, role, recipientCompressedPub, unixSec)
	copy(out[:], SignDigest(priv, digest))
	return out, nil
}

// VerifyCASParticipantAuthV2 verifies V2 field invariants (including recipientCompressedPub == pubCompressed)
// and the 64-byte compact low-S signature over CASParticipantAuthV2Digest.
func VerifyCASParticipantAuthV2(
	pubCompressed []byte,
	chainID string,
	targetHost string,
	method string,
	path string,
	kind string,
	objectPlainSHA256 [32]byte,
	taskID [32]byte,
	role string,
	recipientCompressedPub []byte,
	unixSec uint64,
	sig []byte,
) error {
	if err := validateCASParticipantAuthV2Params(pubCompressed, chainID, targetHost, method, path, kind, role, recipientCompressedPub, unixSec); err != nil {
		return err
	}
	digest := CASParticipantAuthV2Digest(chainID, targetHost, method, path, kind, objectPlainSHA256, taskID, role, recipientCompressedPub, unixSec)
	return VerifyDigestSignature(pubCompressed, digest[:], sig)
}

// VerifyCASParticipantAuthV2At verifies bounded timestamp skew (default 300s, max 900s),
// V2 request-binding invariants (non-empty chainID, targetHost, method, path, kind, valid role,
// 33-byte compressed recipientCompressedPub matching pubCompressed), and the 64-byte low-S signature.
func VerifyCASParticipantAuthV2At(
	pubCompressed []byte,
	chainID string,
	targetHost string,
	method string,
	path string,
	kind string,
	objectPlainSHA256 [32]byte,
	taskID [32]byte,
	role string,
	recipientCompressedPub []byte,
	unixSec, nowUnixSec, maxSkewSec uint64,
	sig []byte,
) error {
	if err := ValidateCASAuthTimestamp(unixSec, nowUnixSec, maxSkewSec); err != nil {
		return err
	}
	return VerifyCASParticipantAuthV2(pubCompressed, chainID, targetHost, method, path, kind, objectPlainSHA256, taskID, role, recipientCompressedPub, unixSec, sig)
}

// CanonicalTVP1AAD returns the canonical AEAD Associated Data for TVP1 private MediaCAS envelopes:
// "TRUEOPEN_CAS_V1:<kind>:<64-lower-hex-plaintext-sha256>".
func CanonicalTVP1AAD(kind string, plainSHA256 [32]byte) []byte {
	return []byte("TRUEOPEN_CAS_V1:" + strings.ToLower(strings.TrimSpace(kind)) + ":" + hex.EncodeToString(plainSHA256[:]))
}

// SealTVP1Envelope encrypts plaintext (whose SHA-256 commits the CAS address) into the
// canonical cross-language TVP1 envelope:
//
//	"TVP1" (4B) || alg (1B: 1=ChaCha20-Poly1305, 2=AES-256-GCM) || nonce (12B) || ciphertext_with_16B_tag
func SealTVP1Envelope(alg byte, key [32]byte, kind string, plaintext []byte) ([]byte, [32]byte, error) {
	plainSHA := sha256.Sum256(plaintext)
	var aead cipher.AEAD
	var err error
	switch alg {
	case TVP1AlgChaCha20Poly1305:
		aead, err = chacha20poly1305.New(key[:])
	case TVP1AlgAES256GCM:
		var blk cipher.Block
		blk, err = aes.NewCipher(key[:])
		if err == nil {
			aead, err = cipher.NewGCM(blk)
		}
	default:
		return nil, plainSHA, fmt.Errorf("unsupported TVP1 algorithm %d", alg)
	}
	if err != nil {
		return nil, plainSHA, err
	}
	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, plainSHA, err
	}
	aad := CanonicalTVP1AAD(kind, plainSHA)
	ct := aead.Seal(nil, nonce[:], plaintext, aad)
	out := make([]byte, 0, 4+1+12+len(ct))
	out = append(out, []byte(TVP1EnvelopeMagic)...)
	out = append(out, alg)
	out = append(out, nonce[:]...)
	out = append(out, ct...)
	return out, plainSHA, nil
}

// OpenTVP1Envelope decrypts a canonical TVP1 MediaCAS envelope and verifies
// SHA-256(plaintext) == expectedPlainSHA256.
func OpenTVP1Envelope(key [32]byte, kind string, expectedPlainSHA256 [32]byte, envelope []byte) ([]byte, error) {
	if len(envelope) < 4+1+12+16 || string(envelope[:4]) != TVP1EnvelopeMagic {
		return nil, fmt.Errorf("invalid TVP1 envelope header")
	}
	alg := envelope[4]
	nonce := envelope[5:17]
	ct := envelope[17:]
	var aead cipher.AEAD
	var err error
	switch alg {
	case TVP1AlgChaCha20Poly1305:
		aead, err = chacha20poly1305.New(key[:])
	case TVP1AlgAES256GCM:
		var blk cipher.Block
		blk, err = aes.NewCipher(key[:])
		if err == nil {
			aead, err = cipher.NewGCM(blk)
		}
	default:
		return nil, fmt.Errorf("unsupported TVP1 algorithm %d", alg)
	}
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, CanonicalTVP1AAD(kind, expectedPlainSHA256))
	if err != nil {
		return nil, fmt.Errorf("TVP1 AEAD open failed: %w", err)
	}
	if sha256.Sum256(pt) != expectedPlainSHA256 {
		return nil, fmt.Errorf("TVP1 decrypted plaintext sha256 mismatch")
	}
	return pt, nil
}
