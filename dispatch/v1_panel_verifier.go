package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

// V1 protocol, off-chain wiring package C: the pure rules a V1 panel Verifier
// (Cortex) and the Task Keeper (node) must compute identically.
//
//   - V1PanelValueRoot: verifier_value_root of a V1 panel reveal
//     (TRUEOPEN_V1_PANEL_RESULT_V1, C3), opened by the result commitment.
//   - EvaluateV1VerifierBillingCheck, InputTokensWithinV1AuditTolerance and
//     AudioDurationWithinHeaderTolerance: the Verifier's billing verdict rules
//     (C6 §2.1, §3.2; ruling N-11), moved here from node
//     x/task/types/v1_billing.go so that the Verifier and the chain share one
//     implementation. Vectors: testdata/v1/task/v1_panel_result_v1.json and
//     testdata/v1/task/v1_verifier_billing_v1.json.

// DomainV1PanelResultV1 is the registered domain of the V1 panel value root.
const DomainV1PanelResultV1 = "TRUEOPEN_V1_PANEL_RESULT_V1"

// V1PanelMaxPrimaryMetrics is the most primary metric slots a V1 panel reveal
// carries (node V1PanelMaxStepSlots).
const V1PanelMaxPrimaryMetrics = 4

// V1PanelResultSchemaVersion is the ResultReceiptV3 schema_version of a V1
// panel reveal; its signing digest frames billing_check_verdict (uint32_be)
// and verified_billing_units (uint64_be) after field 18.
const V1PanelResultSchemaVersion uint32 = 4

// BillingCheckVerdict values (task.v1.BillingCheckVerdictV1).
const (
	BillingCheckVerdictUnspecified        uint32 = 0
	BillingCheckVerdictPassed             uint32 = 1
	BillingCheckVerdictMismatch           uint32 = 2
	BillingCheckVerdictDigestClueReferArb uint32 = 3
)

// Audio duration header tolerance bounds (node v1_params.go) and the absolute
// floor of the duration check, in milliseconds.
const (
	V1AudioDurationToleranceMinBps uint32 = 10
	V1AudioDurationToleranceMaxBps uint32 = 2_000
	V1AudioDurationFloorMs         uint64 = 500
	// V1InputTokenExactTolerance is the prompt token over-reporting allowance
	// when the decoded prompt equals input.bin (C6-03).
	V1InputTokenExactTolerance uint64 = 2
)

// ErrV1Billing marks invalid inputs to the V1 Verifier billing rules.
var ErrV1Billing = errors.New("dispatch: invalid V1 verifier billing input")

// V1PanelResult is what a V1 panel reveal binds into verifier_value_root.
// MetricSummaryHash is the TRUEOPEN_METRIC_SUMMARY_V1 digest of the revealed
// metric summary (of the empty summary on a step-sampled profile).
type V1PanelResult struct {
	ChainID                 string
	TaskID                  [32]byte
	VerifyRound             uint32
	VerifierOperatorAddress string
	MetricSummaryHash       [32]byte
	PrimaryMetrics          []uint32
	IsolatedPositionBreach  bool
	BillingCheckVerdict     uint32
	VerifiedBillingUnits    uint64
}

// V1PanelValueRoot is H_FIELDS_V1("TRUEOPEN_V1_PANEL_RESULT_V1", chain_id,
// task_id, uint32_be(verify_round), verifier raw20, metric_summary_hash,
// uint32_be(len(primary)) || uint32_be(primary[i])..., uint32_be(breach),
// uint32_be(billing_check_verdict), uint64_be(verified_billing_units)).
func V1PanelValueRoot(in V1PanelResult) ([32]byte, error) {
	if in.ChainID == "" {
		return [32]byte{}, fmt.Errorf("chain_id is required")
	}
	if in.TaskID == ([32]byte{}) {
		return [32]byte{}, fmt.Errorf("task_id must be non-zero")
	}
	if len(in.PrimaryMetrics) > V1PanelMaxPrimaryMetrics {
		return [32]byte{}, fmt.Errorf("at most %d primary metrics", V1PanelMaxPrimaryMetrics)
	}
	verifier, err := AddressBytes(in.VerifierOperatorAddress)
	if err != nil {
		return [32]byte{}, err
	}
	primary := Uint32(uint32(len(in.PrimaryMetrics)))
	for _, v := range in.PrimaryMetrics {
		primary = append(primary, Uint32(v)...)
	}
	breach := uint32(0)
	if in.IsolatedPositionBreach {
		breach = 1
	}
	return HashFields(DomainV1PanelResultV1,
		[]byte(in.ChainID), in.TaskID[:], Uint32(in.VerifyRound), verifier, in.MetricSummaryHash[:], primary,
		Uint32(breach), Uint32(in.BillingCheckVerdict), Uint64(in.VerifiedBillingUnits)), nil
}

func isZero32(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// EvaluateV1VerifierBillingCheck is the Verifier's billing verdict on a
// sampled V1 task (C6 §2.1, ruling N-11):
//  1. material that itself proves inflated or invalid billing
//     (!materialSelfConsistent) is MISMATCH;
//  2. RULE_UNCOVERED skips the digest comparison: PASSED;
//  3. SUSPECTED_MISMATCH with self-consistent material: PASSED when the
//     recomputed digest equals the attested one, DIGEST_CLUE_REFER_ARB
//     otherwise (never MISMATCH);
//  4. no anomaly (a VERIFIED billing check): PASSED.
func EvaluateV1VerifierBillingCheck(anomalyClass uint32, onChainAttestedDigest []byte, materialSelfConsistent bool, recomputedAttestedDigest []byte) (uint32, error) {
	if !materialSelfConsistent {
		return BillingCheckVerdictMismatch, nil
	}
	switch anomalyClass {
	case BillingAnomalyRuleUncovered, BillingAnomalyUnspecified:
		return BillingCheckVerdictPassed, nil
	case BillingAnomalySuspectedMismatch:
		if len(onChainAttestedDigest) != 32 || isZero32(onChainAttestedDigest) {
			return BillingCheckVerdictUnspecified, fmt.Errorf("%w: SUSPECTED_MISMATCH task lacks a non-zero 32-byte attested_billing_digest", ErrV1Billing)
		}
		if len(recomputedAttestedDigest) != 32 || isZero32(recomputedAttestedDigest) {
			return BillingCheckVerdictUnspecified, fmt.Errorf("%w: recomputed attested_billing_digest must be a non-zero 32-byte digest", ErrV1Billing)
		}
		if bytes.Equal(onChainAttestedDigest, recomputedAttestedDigest) {
			return BillingCheckVerdictPassed, nil
		}
		return BillingCheckVerdictDigestClueReferArb, nil
	default:
		return BillingCheckVerdictUnspecified, fmt.Errorf("%w: unknown billing_anomaly_class %d", ErrV1Billing, anomalyClass)
	}
}

// InputTokensWithinV1AuditTolerance: when the decoded prompt equals
// input.bin, only over-reporting by more than V1InputTokenExactTolerance
// fails.
func InputTokensWithinV1AuditTolerance(minerReportedInputTokens, verifierInputTokens uint64) bool {
	if minerReportedInputTokens <= verifierInputTokens {
		return true
	}
	return minerReportedInputTokens-verifierInputTokens <= V1InputTokenExactTolerance
}

// AudioDurationWithinHeaderTolerance reports whether minerDurationMs exceeds
// scannedDurationMs by no more than max(500 ms, floor(scanned * bps / 10000));
// reporting at or below the scan always passes (only over-reporting fails).
func AudioDurationWithinHeaderTolerance(minerDurationMs, scannedDurationMs uint64, toleranceBps uint32) (bool, error) {
	if toleranceBps < V1AudioDurationToleranceMinBps || toleranceBps > V1AudioDurationToleranceMaxBps {
		return false, fmt.Errorf("%w: audio_duration_header_tolerance_bps %d outside [%d, %d]", ErrV1Billing,
			toleranceBps, V1AudioDurationToleranceMinBps, V1AudioDurationToleranceMaxBps)
	}
	if minerDurationMs <= scannedDurationMs {
		return true, nil
	}
	hi, lo := bits.Mul64(scannedDurationMs, uint64(toleranceBps))
	bpsAllow, _ := bits.Div64(hi, lo, 10_000)
	allow := max(V1AudioDurationFloorMs, bpsAllow)
	return minerDurationMs-scannedDurationMs <= allow, nil
}

// DomainV1StepSamplePositionsV1 prefixes the plain SHA-256 a V1 Verifier draws
// its two raw step positions with (docs/V1_AUDIT_MATERIAL.md "Step-sampled
// recompute"). It is not an H_FIELDS_V1 frame.
const DomainV1StepSamplePositionsV1 = "TRUEOPEN_V1_STEP_SAMPLE_POSITIONS_V1"

// V1StepSamplePositions is
// SHA-256(domain || height_seed || task_id || verifier_raw20) read as two
// uint64_be values: the raw step positions one Verifier checks.
func V1StepSamplePositions(heightSeed []byte, taskID [32]byte, verifierOperatorAddress string) ([2]uint64, error) {
	if len(heightSeed) != 32 {
		return [2]uint64{}, fmt.Errorf("height_seed must be 32 bytes")
	}
	verifier, err := AddressBytes(verifierOperatorAddress)
	if err != nil {
		return [2]uint64{}, err
	}
	h := sha256.New()
	h.Write([]byte(DomainV1StepSamplePositionsV1))
	h.Write(heightSeed)
	h.Write(taskID[:])
	h.Write(verifier)
	sum := h.Sum(nil)
	return [2]uint64{binary.BigEndian.Uint64(sum[0:8]), binary.BigEndian.Uint64(sum[8:16])}, nil
}
