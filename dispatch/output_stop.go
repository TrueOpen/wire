package dispatch

import (
	"errors"
	"fmt"
	"math"
)

// OutputVoucherSchemeEIP712 is the only signature_scheme of an OutputVoucherV1.
const OutputVoucherSchemeEIP712 = "eip712"

// ErrOutputStop marks an OutputVoucherV1 that is no output stop.
var ErrOutputStop = errors.New("dispatch: invalid output stop")

// OutputStop is an OutputVoucherV1 received as an output stop: its signed
// content, and what is needed to check its signature.
type OutputStop struct {
	Voucher          OutputVoucher
	SignatureChainID uint64
	UserSignature    []byte
}

// ParseOutputStop reads raw, an encoded task.v1.OutputVoucherV1, as an output
// stop: at most MaxOutputStopBytes, no field the message does not have,
// schema_version 1, signature_scheme "eip712", final set, 32-byte session_id,
// task_hash and dispatch_ticket_hash, signature_chain_id in 1..MaxInt64 and a
// 65-byte signature. It checks the form only. The receiver still compares
// chain_id, the Session, the sequence, task_hash and dispatch_ticket_hash with
// the order it holds, and recovers the signature, over the EIP-712 digest of
// Voucher.Digest(), to the signer of the order. cumulative_tokens may be any
// count, zero too.
func ParseOutputStop(raw []byte) (OutputStop, error) {
	if len(raw) > MaxOutputStopBytes {
		return OutputStop{}, fmt.Errorf("%w: %d bytes, at most %d", ErrOutputStop, len(raw), MaxOutputStopBytes)
	}
	fields, err := decode("task.v1.OutputVoucherV1", raw, 0)
	if err != nil {
		return OutputStop{}, fmt.Errorf("%w: %v", ErrOutputStop, err)
	}
	chainID := scalarAt(fields, 10)
	switch {
	case scalarAt(fields, 1) != 1:
		return OutputStop{}, fmt.Errorf("%w: schema_version must be 1", ErrOutputStop)
	case string(bytesAt(fields, 9)) != OutputVoucherSchemeEIP712:
		return OutputStop{}, fmt.Errorf("%w: signature_scheme must be %s", ErrOutputStop, OutputVoucherSchemeEIP712)
	case scalarAt(fields, 8) != 1:
		return OutputStop{}, fmt.Errorf("%w: the voucher is not final", ErrOutputStop)
	case len(bytesAt(fields, 3)) != 32 || len(bytesAt(fields, 5)) != 32 || len(bytesAt(fields, 6)) != 32:
		return OutputStop{}, fmt.Errorf("%w: session_id, task_hash and dispatch_ticket_hash are 32 bytes", ErrOutputStop)
	case chainID == 0 || chainID > math.MaxInt64:
		return OutputStop{}, fmt.Errorf("%w: signature_chain_id must be in 1..MaxInt64", ErrOutputStop)
	case len(bytesAt(fields, 11)) != 65:
		return OutputStop{}, fmt.Errorf("%w: user_signature is 65 bytes", ErrOutputStop)
	}
	out := OutputStop{SignatureChainID: chainID, UserSignature: bytesAt(fields, 11)}
	out.Voucher = OutputVoucher{ChainID: string(bytesAt(fields, 2)), OrderSequence: scalarAt(fields, 4), CumulativeTokens: scalarAt(fields, 7), Final: true}
	copy(out.Voucher.SessionID[:], bytesAt(fields, 3))
	copy(out.Voucher.TaskHash[:], bytesAt(fields, 5))
	copy(out.Voucher.DispatchTicketHash[:], bytesAt(fields, 6))
	return out, nil
}
