package dispatch

// Modes of a row of DispatchParamsV1.input_attestation_schedule.
const (
	// InputAttestationOff: tickets carry no issue_height and accepts attest
	// nothing.
	InputAttestationOff uint32 = 0
	// InputAttestationOptional: an accept may carry input_held.
	InputAttestationOptional uint32 = 1
	// InputAttestationRequired: only an accept that carries input_held can be
	// recorded.
	InputAttestationRequired uint32 = 2
)

// InputAttestationRow is task.v1.InputAttestationRowV1 without the generated
// import.
type InputAttestationRow struct {
	EffectiveHeight         uint64
	Mode                    uint32
	MaxUnwitnessedSkips     uint32
	AttestedRecordLagBlocks uint64
	DispatchWalkMaxBlocks   uint64
}

// InputAttestationRuleHeight is the height that selects the row of an order. Both
// inputs are signed, so the chain, Task Builders and Workers derive the same row
// whenever they look.
func InputAttestationRuleHeight(earliestSubmitHeight, boundChangeHeight uint64) uint64 {
	return max(earliestSubmitHeight, boundChangeHeight)
}

// InputAttestationRowAt returns the last row whose effective_height is at or
// below height, and the zero row, which is mode 0, when there is none. rows are
// the current parameters' list, in increasing order of effective_height.
func InputAttestationRowAt(rows []InputAttestationRow, height uint64) InputAttestationRow {
	var current InputAttestationRow
	for _, row := range rows {
		if row.EffectiveHeight > height {
			break
		}
		current = row
	}
	return current
}
