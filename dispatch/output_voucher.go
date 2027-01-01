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

// Digest is the voucherDigest of the EIP-712 message. It does not cover the
// signature.
func (v OutputVoucher) Digest() [32]byte {
	final := []byte{0}
	if v.Final {
		final[0] = 1
	}
	return HashFields(DomainOutputVoucherV1, Uint32(1), []byte(v.ChainID), v.SessionID[:], Uint64(v.OrderSequence),
		v.TaskHash[:], v.DispatchTicketHash[:], Uint64(v.CumulativeTokens), final)
}
