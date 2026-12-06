package dispatch

import (
	"bytes"
	"fmt"
	"math"
)

// MaxBuilderSyncEntries bounds items and output chunks in one 1 MiB request.
const MaxBuilderSyncEntries = 128

func validateBuilderSyncShape(name string, fields decoded) error {
	switch name {
	case "nexus.v1.SyncRequest":
		if len(fields[1]) != 1 {
			return fmt.Errorf("%w: sync batch is required", ErrDecode)
		}
		if len(fields[2]) != 0 && len(bytesAt(fields, 2)) != SignatureSize {
			return fmt.Errorf("%w: sync signature must be raw64", ErrDecode)
		}
	case "nexus.v1.BuilderSyncBatchV1":
		if scalarAt(fields, 1) != 1 || len(bytesAt(fields, 2)) == 0 || len(bytesAt(fields, 7)) == 0 || bytes.Equal(bytesAt(fields, 3), bytesAt(fields, 4)) || len(fields[9]) == 0 && len(fields[10]) == 0 || len(fields[9]) > MaxBuilderSyncEntries {
			return fmt.Errorf("%w: sync batch scope, version or size", ErrDecode)
		}
		var previous uint64
		for i, raw := range fields[9] {
			item, err := decode("nexus.v1.BuilderSyncItemV1", raw.bytes, 1)
			if err != nil {
				return err
			}
			sequence := scalarAt(item, 1)
			if sequence == 0 || i > 0 && (previous == math.MaxUint64 || sequence != previous+1) {
				return fmt.Errorf("%w: sync item sequences must be consecutive", ErrDecode)
			}
			previous = sequence
		}
		return validateBuilderSyncScopes(fields)
	case "nexus.v1.BuilderSyncItemV1":
		selected := false
		for number := uint32(2); number <= 6; number++ {
			selected = selected || len(fields[number]) != 0
		}
		if scalarAt(fields, 1) == 0 || !selected {
			return fmt.Errorf("%w: sync item requires a positive sequence and one payload", ErrDecode)
		}
	case "nexus.v1.BuilderSyncInputChunkV1":
		offset, size, data := scalarAt(fields, 5), scalarAt(fields, 3), uint64(len(bytesAt(fields, 6)))
		if offset > size || data > size-offset {
			return fmt.Errorf("%w: sync input range exceeds whole-input size", ErrDecode)
		}
	case "nexus.v1.BuilderSyncAttemptV1":
		outcome := scalarAt(fields, 3)
		if outcome == 1 && len(fields[6]) == 0 || outcome == 2 && len(fields[4]) == 0 {
			return fmt.Errorf("%w: accepted/rejected sync attempt lacks its signed outcome", ErrDecode)
		}
		if outcome == 7 {
			if len(fields[7]) == 0 {
				return fmt.Errorf("%w: INPUT_UNAVAILABLE sync attempt lacks its signed InputUnavailableClaimV1", ErrDecode)
			}
			ticket, err := decode("task.v1.DispatchTicketV1", bytesAt(fields, 1), 1)
			if err != nil {
				return err
			}
			ticketDigest, err := SigningDigest("task.v1.DispatchTicketV1", bytesAt(fields, 1))
			if err != nil {
				return err
			}
			target, err := decode("task.v1.CandidateMemberRefV1", bytesAt(ticket, 18), 2)
			if err != nil {
				return err
			}
			claim, err := decode("task.v1.InputUnavailableClaimV1", bytesAt(fields, 7), 1)
			if err != nil {
				return err
			}
			reason := scalarAt(claim, 8)
			if reason != 1 && reason != 3 && reason != 4 && reason != 5 {
				return fmt.Errorf("%w: sync input_unavailable_claim forbids reason %d (CIPHERTEXT_HASH_MISMATCH cannot void an attempt)", ErrDecode, reason)
			}
			if !bytes.Equal(bytesAt(claim, 2), bytesAt(ticket, 2)) ||
				!bytes.Equal(bytesAt(claim, 3), bytesAt(ticket, 3)) ||
				!bytes.Equal(bytesAt(claim, 4), ticketDigest[:]) ||
				!bytes.Equal(bytesAt(claim, 6), bytesAt(target, 4)) {
				return fmt.Errorf("%w: sync input_unavailable_claim scope differs from ticket", ErrDecode)
			}
		} else if len(fields[7]) != 0 {
			return fmt.Errorf("%w: input_unavailable_claim is permitted only for INPUT_UNAVAILABLE attempts", ErrDecode)
		}
	case "nexus.v1.OutputChunkV1":
		if len(bytesAt(fields, 3)) != 32 || len(bytesAt(fields, 4)) != SignatureSize || len(bytesAt(fields, 8)) != 32 || len(bytesAt(fields, 5)) != 0 || len(bytesAt(fields, 6)) != 0 {
			return fmt.Errorf("%w: output chunk commitment, signature or inactive attachment", ErrDecode)
		}
	case "nexus.v1.OutputFinV1":
		if len(bytesAt(fields, 2)) != 32 || len(bytesAt(fields, 4)) != SignatureSize || len(bytesAt(fields, 5)) != 32 || scalarAt(fields, 3) < 1 || scalarAt(fields, 3) > 6 {
			return fmt.Errorf("%w: output Fin commitment, signature or finish reason", ErrDecode)
		}
	case "nexus.v1.BuilderSyncOutputV1":
		if len(fields[4]) > MaxBuilderSyncEntries || len(fields[4]) == 0 && len(fields[5]) == 0 {
			return fmt.Errorf("%w: sync output must contain bounded frames", ErrDecode)
		}
		var previous uint64
		for i, raw := range fields[4] {
			chunk, err := decode("nexus.v1.OutputChunkV1", raw.bytes, 1)
			if err != nil {
				return err
			}
			sequence := scalarAt(chunk, 1)
			if !bytes.Equal(bytesAt(chunk, 8), bytesAt(fields, 1)) || i > 0 && (previous == math.MaxUint64 || sequence != previous+1) {
				return fmt.Errorf("%w: sync output sequence or ticket mismatch", ErrDecode)
			}
			previous = sequence
		}
		if len(fields[5]) != 0 {
			fin, err := decode("nexus.v1.OutputFinV1", bytesAt(fields, 5), 1)
			if err != nil {
				return err
			}
			if !bytes.Equal(bytesAt(fin, 5), bytesAt(fields, 1)) || len(fields[4]) != 0 && scalarAt(fin, 1) != previous {
				return fmt.Errorf("%w: sync Fin sequence or ticket mismatch", ErrDecode)
			}
			if len(fields[4]) != 0 {
				last, err := decode("nexus.v1.OutputChunkV1", fields[4][len(fields[4])-1].bytes, 1)
				if err != nil {
					return err
				}
				if !bytes.Equal(bytesAt(fin, 2), bytesAt(last, 3)) {
					return fmt.Errorf("%w: sync Fin root differs from its last chunk", ErrDecode)
				}
			}
		}
		ticket, err := SigningDigest("task.v1.DispatchTicketV1", bytesAt(fields, 2))
		if err != nil {
			return err
		}
		if !bytes.Equal(ticket[:], bytesAt(fields, 1)) {
			return fmt.Errorf("%w: sync output winner ticket commitment differs", ErrDecode)
		}
		hasHdr, hasKP := len(fields[6]) > 0, len(fields[7]) > 0
		if hasHdr != hasKP {
			return fmt.Errorf("%w: encrypted sync output requires both output_stream_header and output_key_package", ErrDecode)
		}
		if hasHdr {
			winnerTicket, err := decode("task.v1.DispatchTicketV1", bytesAt(fields, 2), 1)
			if err != nil {
				return err
			}
			hdr, err := decode("task.v1.OutputStreamHeaderProofV1", bytesAt(fields, 6), 1)
			if err != nil {
				return err
			}
			if !bytes.Equal(bytesAt(hdr, 1), bytesAt(winnerTicket, fieldNumber("task.v1.DispatchTicketV1", "task_hash"))) {
				return fmt.Errorf("%w: sync output stream header task_hash mismatch", ErrDecode)
			}
			if !bytes.Equal(bytesAt(hdr, 2), bytesAt(fields, 1)) {
				return fmt.Errorf("%w: sync output stream header ticket mismatch", ErrDecode)
			}
			kp, err := decode("task.v1.KeyPackageV1", bytesAt(fields, 7), 1)
			if err != nil {
				return err
			}
			if !bytes.Equal(bytesAt(kp, 3), bytesAt(hdr, 4)) {
				return fmt.Errorf("%w: sync output key_package recipient_pubkey differs from stream header", ErrDecode)
			}
			kpHash := keyPackageHashFromDecoded(kp)
			if !bytes.Equal(kpHash[:], bytesAt(hdr, 6)) {
				return fmt.Errorf("%w: sync output key_package digest differs from stream header", ErrDecode)
			}
		}
	case "nexus.v1.SyncResponse":
		received, sealed, notHeld := scalarAt(fields, 2) != 0, scalarAt(fields, 4) != 0, scalarAt(fields, 6) != 0
		if !received && (scalarAt(fields, 3) != 0 || sealed) || received && notHeld {
			return fmt.Errorf("%w: contradictory sync output acknowledgement", ErrDecode)
		}
	}
	return nil
}

// validateBuilderSyncScopes checks identities available inside one batch. Task
// versions may change under RBF, so task_hash is not frozen for the whole stream.
func validateBuilderSyncScopes(batch decoded) error {
	if len(bytesAt(batch, 5)) != 32 || len(bytesAt(batch, 8)) != 32 {
		return fmt.Errorf("%w: sync Session and BuilderSet must be raw32", ErrDecode)
	}
	task := HashFields("TRUEOPEN_TASK_ID_V1", bytesAt(batch, 5), Uint64(scalarAt(batch, 6)))
	checkDispatch := func(name string, raw []byte) error {
		message, err := decode(name, raw, 1)
		if err != nil {
			return err
		}
		if !bytes.Equal(bytesAt(message, 2), bytesAt(batch, 2)) || !bytes.Equal(bytesAt(message, 3), task[:]) || !bytes.Equal(bytesAt(message, 5), bytesAt(batch, 5)) || scalarAt(message, 6) != scalarAt(batch, 6) || !bytes.Equal(bytesAt(message, 7), bytesAt(batch, 3)) {
			return fmt.Errorf("%w: sync dispatch identity differs from its batch", ErrDecode)
		}
		return nil
	}
	attemptOutcomes := make(map[[32]byte]uint64)
	claimDigests := make(map[[32]byte][32]byte)
	var records []decoded
	for _, raw := range batch[9] {
		item, err := decode("nexus.v1.BuilderSyncItemV1", raw.bytes, 1)
		if err != nil {
			return err
		}
		switch {
		case len(item[2]) != 0:
			round, err := decode("nexus.v1.BuilderSyncRoundV1", bytesAt(item, 2), 1)
			if err != nil {
				return err
			}
			roster, err := decode("task.v1.DispatchRosterV1", bytesAt(round, 5), 1)
			if err != nil {
				return err
			}
			root, err := decode("task.v1.SignedHandraiseRootV1", bytesAt(round, 7), 1)
			if err != nil {
				return err
			}
			if !bytes.Equal(bytesAt(round, 1), task[:]) || !bytes.Equal(bytesAt(roster, 1), task[:]) || !bytes.Equal(bytesAt(root, 1), bytesAt(batch, 2)) || !bytes.Equal(bytesAt(root, 2), bytesAt(batch, 3)) {
				return fmt.Errorf("%w: sync round identity differs from its batch", ErrDecode)
			}
		case len(item[4]) != 0:
			attempt, err := decode("nexus.v1.BuilderSyncAttemptV1", bytesAt(item, 4), 1)
			if err != nil {
				return err
			}
			if err := checkDispatch("task.v1.DispatchTicketV1", bytesAt(attempt, 1)); err != nil {
				return err
			}
			td, err := SigningDigest("task.v1.DispatchTicketV1", bytesAt(attempt, 1))
			if err != nil {
				return err
			}
			outcome := scalarAt(attempt, 3)
			if prev, exists := attemptOutcomes[td]; exists && prev != 0 && prev != outcome {
				return fmt.Errorf("%w: conflicting sync attempt outcomes for the same ticket", ErrDecode)
			}
			if outcome != 0 {
				attemptOutcomes[td] = outcome
			} else if _, exists := attemptOutcomes[td]; !exists {
				attemptOutcomes[td] = 0
			}
			if outcome == 7 {
				cd, err := SigningDigest("task.v1.InputUnavailableClaimV1", bytesAt(attempt, 7))
				if err != nil {
					return err
				}
				if prevCD, exists := claimDigests[td]; exists && prevCD != cd {
					return fmt.Errorf("%w: conflicting INPUT_UNAVAILABLE claim digests for the same ticket", ErrDecode)
				}
				claimDigests[td] = cd
			}
		case len(item[5]) != 0:
			record, err := decode("nexus.v1.BuilderSyncRecordV1", bytesAt(item, 5), 1)
			if err != nil {
				return err
			}
			if err := checkDispatch("task.v1.DispatchRecordV1", bytesAt(record, 1)); err != nil {
				return err
			}
			recDec, err := decode("task.v1.DispatchRecordV1", bytesAt(record, 1), 2)
			if err != nil {
				return err
			}
			records = append(records, recDec)
		case len(item[6]) != 0:
			orderItem, err := decode("nexus.v1.BuilderSyncOrderV1", bytesAt(item, 6), 1)
			if err != nil {
				return err
			}
			signed, err := decode("task.v1.SignedOrderV2", bytesAt(orderItem, 1), 1)
			if err != nil {
				return err
			}
			order, err := decode("task.v1.TaskOrderV3", bytesAt(signed, 1), 1)
			if err != nil {
				return err
			}
			header, err := decode("nexus.v1.DispatchResultHeaderV1", bytesAt(orderItem, 2), 1)
			if err != nil {
				return err
			}
			if !bytes.Equal(bytesAt(order, 2), bytesAt(batch, 2)) || !bytes.Equal(bytesAt(order, 4), bytesAt(batch, 5)) || scalarAt(order, 5) != scalarAt(batch, 6) || !bytes.Equal(bytesAt(order, 24), bytesAt(batch, 7)) || !bytes.Equal(bytesAt(order, 25), bytesAt(batch, 8)) || !bytes.Equal(bytesAt(header, 1), task[:]) || scalarAt(header, 4) != 2 {
				return fmt.Errorf("%w: sync order identity or recorded status differs", ErrDecode)
			}
			if err := checkDispatch("task.v1.DispatchTicketV1", bytesAt(header, 2)); err != nil {
				return err
			}
		}
	}
	// Reconcile within-batch records against both standalone synced attempts
	// AND other records in the same batch (so record-only conflicting outcomes
	// or INPUT_UNAVAILABLE claim digests are also caught). Consumers must also
	// persist (dispatch_ticket_hash -> outcome, claim_digest) across batches and
	// verify Worker signatures on input_unavailable_claim via VerifyDispatchProof.
	recordOutcomes := make(map[[32]byte]uint64)
	recordClaimDigests := make(map[[32]byte][32]byte)
	for _, rec := range records {
		for _, rRaw := range rec[18] {
			rnd, err := decode("task.v1.DispatchRoundV1", rRaw.bytes, 3)
			if err != nil {
				return err
			}
			for _, aRaw := range rnd[4] {
				att, err := decode("task.v1.DispatchAttemptV1", aRaw.bytes, 4)
				if err != nil {
					return err
				}
				var td [32]byte
				copy(td[:], bytesAt(att, 1))
				recOutcome := scalarAt(att, 4)
				if prevRec, exists := recordOutcomes[td]; exists && prevRec != 0 && recOutcome != 0 && prevRec != recOutcome {
					return fmt.Errorf("%w: conflicting recorded attempt outcomes for the same ticket", ErrDecode)
				}
				if recOutcome != 0 {
					recordOutcomes[td] = recOutcome
				}
				if syncOutcome, ok := attemptOutcomes[td]; ok && syncOutcome != 0 && syncOutcome != recOutcome {
					return fmt.Errorf("%w: recorded attempt outcome differs from sync attempt", ErrDecode)
				}
				if recOutcome == 7 {
					var recDig [32]byte
					copy(recDig[:], bytesAt(att, 5))
					if prevDig, exists := recordClaimDigests[td]; exists && prevDig != recDig {
						return fmt.Errorf("%w: conflicting recorded INPUT_UNAVAILABLE claim digests for the same ticket", ErrDecode)
					}
					recordClaimDigests[td] = recDig
					if cd, ok := claimDigests[td]; ok && recDig != cd {
						return fmt.Errorf("%w: recorded INPUT_UNAVAILABLE attempt digest differs from sync claim", ErrDecode)
					}
				}
			}
		}
	}
	if len(batch[10]) != 0 {
		output, err := decode("nexus.v1.BuilderSyncOutputV1", bytesAt(batch, 10), 1)
		if err != nil {
			return err
		}
		if err := checkDispatch("task.v1.DispatchTicketV1", bytesAt(output, 2)); err != nil {
			return err
		}
	}
	return nil
}

// BuilderSyncItemCanonicalBytes returns the typed canonical projection of one
// strictly decoded nexus.v1.BuilderSyncItemV1: exactly the REPEATED_V1 element
// that a SyncRequest signature commits to for that item, sequence included.
// Two items at the same sequence are the same iff these bytes are equal, so a
// receiver compares them (or a local SHA-256 of them) rather than protobuf
// encodings. Batch scope checks still apply to the enclosing verified batch.
func BuilderSyncItemCanonicalBytes(raw []byte) ([]byte, error) {
	// Depth 2 matches the item's position inside SyncRequest.batch.items.
	fields, err := canonicalFields("nexus.v1.BuilderSyncItemV1", raw, nil, 2)
	if err != nil {
		return nil, err
	}
	return FieldFrame(fields...), nil
}

// VerifyBuilderSyncRequest authenticates the current live transport identity,
// chain and exact receiving operator. The consumer additionally checks immutable
// group membership, business proofs, durable sequencing and chain admission.
// Revoked and retired keys cannot authenticate this live RPC.
func VerifyBuilderSyncRequest(chainID, receiver string, raw []byte, opts ProofKeyOptions) error {
	request, err := decode("nexus.v1.SyncRequest", raw, 0)
	if err != nil {
		return err
	}
	batch, err := decode("nexus.v1.BuilderSyncBatchV1", bytesAt(request, 1), 1)
	if err != nil {
		return err
	}
	if chainID == "" || string(bytesAt(batch, 2)) != chainID || string(bytesAt(batch, 4)) != receiver {
		return fmt.Errorf("%w: sync chain or receiver mismatch", ErrEvidence)
	}
	if _, err := AddressBytes(receiver); err != nil {
		return err
	}
	digest, err := SigningDigest("nexus.v1.SyncRequest", raw)
	if err != nil {
		return err
	}
	key, err := verifyServiceProofSignature(ServiceProofSigner{ParticipantType: ProofParticipantBuilder, OperatorAddress: string(bytesAt(batch, 3))}, digest, bytesAt(request, 2), opts)
	if err != nil {
		return err
	}
	if key.Status != ProofKeyActive {
		return fmt.Errorf("%w: sync requires current ACTIVE transport authority", ErrProofKeyUnavailable)
	}
	return nil
}
