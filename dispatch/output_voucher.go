package dispatch

// DomainOutputVoucherV1 is the domain of the digest of task.v1.OutputVoucherV1.
const DomainOutputVoucherV1 = "TRUEOPEN_OUTPUT_VOUCHER_V1"

// The EIP-712 domain and type an output voucher is signed under. The domain's
// chainId is OutputVoucherV1.signature_chain_id.
const (
	OutputVoucherEIP712Name    = "TrueOpen Output Voucher"
	OutputVoucherEIP712Version = "1"
	OutputVoucherEIP712Type    = "OutputVoucher(string chainId,bytes32 sessionId,uint64 orderSequence,bytes32 taskHash,bytes32 dispatchTicketHash,uint64 cumulativeTokens,bool isFinal,bytes32 voucherDigest)"
)

// Modes of a row of DispatchParamsV1.output_voucher_schedule.
const (
	// OutputVoucherOff: receipts carry no voucher.
	OutputVoucherOff uint32 = 0
	// OutputVoucherOptional: a receipt may carry a voucher.
	OutputVoucherOptional uint32 = 1
	// OutputVoucherRequired: a receipt without a voucher counts as one with a
	// voucher of zero tokens.
	OutputVoucherRequired uint32 = 2
)

// OutputVoucher is the signed content of task.v1.OutputVoucherV1, fields 2-8,
// without the generated import.
type OutputVoucher struct {
	ChainID            string
	SessionID          [32]byte
	OrderSequence      uint64
	TaskHash           [32]byte
	DispatchTicketHash [32]byte
	CumulativeTokens   uint64
	Final              bool
}

// Digest is the voucherDigest of the EIP-712 message and the value of
// InferReceiptV3.output_voucher_hash. It does not cover the signature.
func (v OutputVoucher) Digest() [32]byte {
	final := []byte{0}
	if v.Final {
		final[0] = 1
	}
	return HashFields(DomainOutputVoucherV1, Uint32(1), []byte(v.ChainID), v.SessionID[:], Uint64(v.OrderSequence),
		v.TaskHash[:], v.DispatchTicketHash[:], Uint64(v.CumulativeTokens), final)
}

// OutputVoucherRow is task.v1.OutputVoucherRowV1 without the generated import.
type OutputVoucherRow struct {
	EffectiveHeight uint64
	Mode            uint32
	GraceTokens     uint64
}

// OutputVoucherRuleHeight is the height that selects the row of an order. Both
// inputs are signed, so the chain, Task Builders and Workers derive the same row
// whenever they look.
func OutputVoucherRuleHeight(earliestSubmitHeight, boundChangeHeight uint64) uint64 {
	return max(earliestSubmitHeight, boundChangeHeight)
}

// OutputVoucherRowAt returns the last row whose effective_height is at or below
// height, and the zero row, which is mode 0, when there is none. rows are the
// current parameters' list, in increasing order of effective_height.
func OutputVoucherRowAt(rows []OutputVoucherRow, height uint64) OutputVoucherRow {
	var current OutputVoucherRow
	for _, row := range rows {
		if row.EffectiveHeight > height {
			break
		}
		current = row
	}
	return current
}
