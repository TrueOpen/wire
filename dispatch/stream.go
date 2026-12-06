package dispatch

import (
	"bytes"
	"crypto/ecdh"
	"crypto/elliptic"
	"fmt"
	"math/big"
)

// StreamNonceSize is the authenticated per-connection nonce width.
const StreamNonceSize = 32

// StreamSchemaVersion is the only DispatchStreamBindingV1 version.
const StreamSchemaVersion = 1

var p256Order = elliptic.P256().Params().N

func isValidP256Uncompressed(b []byte) bool {
	if len(b) != 65 || b[0] != 0x04 {
		return false
	}
	_, err := ecdh.P256().NewPublicKey(b)
	return err == nil
}

func isValidP256Scalar32(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	s := new(big.Int).SetBytes(b)
	return s.Sign() > 0 && s.Cmp(p256Order) < 0
}

func keyPackageHashFromDecoded(kp decoded) [32]byte {
	return HashFields("TRUEOPEN_KEY_PACKAGE_V1",
		bytesAt(kp, 1), bytesAt(kp, 2), bytesAt(kp, 3), bytesAt(kp, 4), bytesAt(kp, 5))
}

// ValidateInputUnavailableSegmentIndex enforces the Reason 4
// (CIPHERTEXT_AUTH_FAILED) segment-index bound against the order's committed
// encrypted input_size_bytes: num_segments = (input_size_bytes + 65551) / 65552.
func ValidateInputUnavailableSegmentIndex(inputSizeBytes, failingSegmentIndex uint64) error {
	if inputSizeBytes < 16 {
		return fmt.Errorf("%w: encrypted input_size_bytes must be at least 16", ErrDecode)
	}
	numSegments := (inputSizeBytes-1)/65552 + 1
	if failingSegmentIndex >= numSegments {
		return fmt.Errorf("%w: failing_segment_index %d out of range for %d segments", ErrDecode, failingSegmentIndex, numSegments)
	}
	return nil
}

func deliveredSaltedParamsAttestationDigest(att decoded) [32]byte {
	return HashFields("TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1",
		Uint32(uint32(scalarAt(att, 1))),
		bytesAt(att, 2),
		bytesAt(att, 3),
		bytesAt(att, 9),
		bytesAt(att, 4),
		bytesAt(att, 5),
		bytesAt(att, 6),
		bytesAt(att, 7),
		Uint64(scalarAt(att, 8)))
}

func validateStreamShape(name string, fields decoded) error {
	switch name {
	case "task.v1.KeyPackageV1":
		enc := bytesAt(fields, 1)
		ct := bytesAt(fields, 2)
		pkR := bytesAt(fields, 3)
		ctx := bytesAt(fields, 4)
		pop := bytesAt(fields, 5)
		if !isValidP256Uncompressed(enc) || len(ct) != 48 || !isValidP256Uncompressed(pkR) || len(ctx) != 32 || len(pop) != 97 || !isValidP256Uncompressed(pop[:65]) || !isValidP256Scalar32(pop[65:]) {
			return fmt.Errorf("%w: malformed KeyPackageV1 curve points, scalar, or widths", ErrDecode)
		}
	case "task.v1.SharedSecretProofV1":
		if !isValidP256Uncompressed(bytesAt(fields, 1)) || !isValidP256Uncompressed(bytesAt(fields, 2)) || !isValidP256Uncompressed(bytesAt(fields, 3)) || !isValidP256Scalar32(bytesAt(fields, 4)) {
			return fmt.Errorf("%w: malformed SharedSecretProofV1 curve points or response scalar", ErrDecode)
		}
	case "task.v1.BuilderInputKeyDeliveryReceiptV1":
		if scalarAt(fields, 1) != 1 || len(bytesAt(fields, 2)) == 0 {
			return fmt.Errorf("%w: BuilderInputKeyDeliveryReceiptV1 requires schema_version 1 and chain_id", ErrDecode)
		}
		if len(fields[10]) > 0 && len(bytesAt(fields, 10)) != SignatureSize {
			return fmt.Errorf("%w: BuilderInputKeyDeliveryReceiptV1 signature must be raw64", ErrDecode)
		}
		if len(bytesAt(fields, 11)) != 32 {
			return fmt.Errorf("%w: BuilderInputKeyDeliveryReceiptV1 requires raw32 delivered_attestation_digest", ErrDecode)
		}
	case "task.v1.InputReadyAckV1":
		if scalarAt(fields, 1) != 1 || len(bytesAt(fields, 2)) == 0 {
			return fmt.Errorf("%w: InputReadyAckV1 requires schema_version 1 and chain_id", ErrDecode)
		}
	case "task.v1.VerifierKeyPackageManifestV1":
		phase := scalarAt(fields, 10)
		producerKind := scalarAt(fields, 5)
		if scalarAt(fields, 1) != 1 || len(bytesAt(fields, 2)) == 0 || phase == 0 {
			return fmt.Errorf("%w: VerifierKeyPackageManifestV1 requires schema_version 1, chain_id, and nonzero phase", ErrDecode)
		}
		switch phase {
		case 1, 2: // WORKER_COMMIT, WORKER_REVEAL
			if producerKind != 2 {
				return fmt.Errorf("%w: WORKER_COMMIT and WORKER_REVEAL manifests require WORKER producer_kind", ErrDecode)
			}
		case 3: // VERIFIER_REVEAL
			if producerKind != 3 {
				return fmt.Errorf("%w: VERIFIER_REVEAL manifest requires VERIFIER producer_kind", ErrDecode)
			}
		default:
			return fmt.Errorf("%w: invalid KeyDeliveryPhaseV1", ErrDecode)
		}
		if len(fields[8]) == 0 {
			return fmt.Errorf("%w: VerifierKeyPackageManifestV1 requires at least one entry", ErrDecode)
		}
		var prevRecip []byte
		var prevUsage, prevKind uint64
		seenEnc := make(map[string]struct{}, len(fields[8]))
		for i, raw := range fields[8] {
			entry, err := decode("task.v1.VerifierKeyPackageEntryV1", raw.bytes, 1)
			if err != nil {
				return err
			}
			recipRaw, err := AddressBytes(string(bytesAt(entry, 1)))
			if err != nil {
				return err
			}
			usage := scalarAt(entry, 2)
			evKind := scalarAt(entry, 3)
			switch phase {
			case 1: // WORKER_COMMIT: OUTPUT (2, 0) or WORKER_TOKEN_OPENING (3, 4)
				if !((usage == 2 && evKind == 0) || (usage == 3 && evKind == 4)) {
					return fmt.Errorf("%w: WORKER_COMMIT entry must be OUTPUT or WORKER_TOKEN_OPENING", ErrDecode)
				}
			case 2: // WORKER_REVEAL: WORKER_VALUE_OPENING (3, 1)
				if !(usage == 3 && evKind == 1) {
					return fmt.Errorf("%w: WORKER_REVEAL entry must be WORKER_VALUE_OPENING", ErrDecode)
				}
			case 3: // VERIFIER_REVEAL: VERIFIER_VALUE_OPENING (4, 2)
				if !(usage == 4 && evKind == 2) {
					return fmt.Errorf("%w: VERIFIER_REVEAL entry must be VERIFIER_VALUE_OPENING", ErrDecode)
				}
			}
			if i > 0 {
				cmp := bytes.Compare(prevRecip, recipRaw)
				if cmp > 0 || (cmp == 0 && (prevUsage > usage || (prevUsage == usage && prevKind >= evKind))) {
					return fmt.Errorf("%w: VerifierKeyPackageManifestV1 entries must be strictly ascending and unique", ErrDecode)
				}
			}
			prevRecip, prevUsage, prevKind = recipRaw, usage, evKind
			kp, err := decode("task.v1.KeyPackageV1", bytesAt(entry, 4), 2)
			if err != nil {
				return err
			}
			encKey := string(bytesAt(kp, 1))
			if _, dup := seenEnc[encKey]; dup {
				return fmt.Errorf("%w: VerifierKeyPackageManifestV1 entries must have pairwise distinct enc", ErrDecode)
			}
			seenEnc[encKey] = struct{}{}
		}
	case "task.v1.BuilderKeyPackageReceiptV1":
		if scalarAt(fields, 1) != 1 || len(bytesAt(fields, 2)) == 0 || scalarAt(fields, 11) == 0 {
			return fmt.Errorf("%w: BuilderKeyPackageReceiptV1 requires schema_version 1, chain_id, and nonzero phase", ErrDecode)
		}
	case "nexus.v1.DispatchOfferNoticeV1":
		if scalarAt(fields, 1) != 1 || len(bytesAt(fields, 2)) == 0 {
			return fmt.Errorf("%w: DispatchOfferNoticeV1 requires schema_version 1 and chain_id", ErrDecode)
		}
	case "task.v1.OutputStreamHeaderProofV1":
		if len(bytesAt(fields, 1)) != 32 || len(bytesAt(fields, 2)) != 32 || scalarAt(fields, 3) != 1 || !isValidP256Uncompressed(bytesAt(fields, 4)) || len(bytesAt(fields, 5)) != 32 || len(bytesAt(fields, 6)) != 32 || scalarAt(fields, 7) == 0 || len(bytesAt(fields, 8)) != SignatureSize {
			return fmt.Errorf("%w: malformed OutputStreamHeaderProofV1 fields", ErrDecode)
		}
	case "task.v1.InputUnavailableClaimV1":
		if scalarAt(fields, 1) != 1 || len(bytesAt(fields, 2)) == 0 {
			return fmt.Errorf("%w: InputUnavailableClaimV1 requires schema_version 1 and chain_id", ErrDecode)
		}
		reason := scalarAt(fields, 8)
		failIdx := scalarAt(fields, 9)
		hasProof := len(fields[10]) > 0
		hasObsHash := len(fields[12]) > 0
		hasAttDig := len(fields[13]) > 0
		switch reason {
		case 1: // BAD_KEY_PACKAGE_SIGNATURE
			if failIdx != 0 || hasProof || hasObsHash || hasAttDig {
				return fmt.Errorf("%w: BAD_KEY_PACKAGE_SIGNATURE forbids segment index, proof, observed hash, and attested digest", ErrDecode)
			}
		case 2: // CIPHERTEXT_HASH_MISMATCH
			if failIdx != 0 || hasProof || !hasObsHash || len(bytesAt(fields, 12)) != 32 || hasAttDig {
				return fmt.Errorf("%w: CIPHERTEXT_HASH_MISMATCH requires raw32 observed_ciphertext_hash only", ErrDecode)
			}
		case 3: // KEY_COMMITMENT_MISMATCH
			if failIdx != 0 || !hasProof || hasObsHash || hasAttDig {
				return fmt.Errorf("%w: KEY_COMMITMENT_MISMATCH requires shared_secret_proof only", ErrDecode)
			}
		case 4: // CIPHERTEXT_AUTH_FAILED (callers with input_size_bytes MUST also enforce failing_segment_index < (input_size_bytes + 65551) / 65552)
			if hasProof || hasObsHash || hasAttDig {
				return fmt.Errorf("%w: CIPHERTEXT_AUTH_FAILED forbids shared_secret_proof, observed hash, and delivered attestation digest", ErrDecode)
			}
		case 5: // ENVELOPE_PARAMS_MISMATCH
			if failIdx != 0 || hasProof || hasObsHash || !hasAttDig || len(bytesAt(fields, 13)) != 32 {
				return fmt.Errorf("%w: ENVELOPE_PARAMS_MISMATCH requires raw32 delivered_attestation_digest only", ErrDecode)
			}
		default:
			return fmt.Errorf("%w: invalid InputUnavailableReasonV1", ErrDecode)
		}
	case "nexus.v1.DispatchInputResponseV1":
		index, count, total := scalarAt(fields, 6), scalarAt(fields, 7), scalarAt(fields, 4)
		chunk := uint64(len(bytesAt(fields, 5)))
		if count == 0 || index >= count || chunk > total || count == 1 && chunk != total || count > 1 && (chunk == 0 || count > total) {
			return fmt.Errorf("%w: input chunk index/count or whole-input size", ErrDecode)
		}
		hasHash := len(fields[10]) > 0
		hasKP := len(fields[11]) > 0
		hasReceipt := len(fields[12]) > 0
		hasAttest := len(fields[13]) > 0
		if !hasHash {
			if hasKP || hasReceipt || hasAttest {
				return fmt.Errorf("%w: encrypted input attachments require key_package_hash", ErrDecode)
			}
		} else {
			if len(bytesAt(fields, 10)) != 32 {
				return fmt.Errorf("%w: key_package_hash must be raw32", ErrDecode)
			}
			if index == 0 {
				if !hasKP || !hasReceipt || !hasAttest {
					return fmt.Errorf("%w: encrypted input chunk 0 requires key_package, delivery_receipt, and salted_generation_params_attestation", ErrDecode)
				}
				kp, err := decode("task.v1.KeyPackageV1", bytesAt(fields, 11), 1)
				if err != nil {
					return err
				}
				kpHash := keyPackageHashFromDecoded(kp)
				if !bytes.Equal(kpHash[:], bytesAt(fields, 10)) {
					return fmt.Errorf("%w: key_package digest differs from key_package_hash", ErrDecode)
				}
				rcpt, err := decode("task.v1.BuilderInputKeyDeliveryReceiptV1", bytesAt(fields, 12), 1)
				if err != nil {
					return err
				}
				if !bytes.Equal(bytesAt(rcpt, 3), bytesAt(fields, 1)) ||
					!bytes.Equal(bytesAt(rcpt, 4), bytesAt(fields, 2)) ||
					!bytes.Equal(bytesAt(rcpt, 5), bytesAt(fields, 3)) ||
					scalarAt(rcpt, 6) != total ||
					!bytes.Equal(bytesAt(rcpt, 7), bytesAt(fields, 10)) {
					return fmt.Errorf("%w: delivery_receipt scope differs from DispatchInputResponseV1", ErrDecode)
				}
				att, err := decode("task.v1.SaltedGenerationParamsAttestationV1", bytesAt(fields, 13), 1)
				if err != nil {
					return err
				}
				attDig := deliveredSaltedParamsAttestationDigest(att)
				if scalarAt(att, 1) != 1 ||
					!bytes.Equal(bytesAt(att, 2), bytesAt(rcpt, 2)) ||
					!bytes.Equal(bytesAt(att, 3), bytesAt(fields, 1)) ||
					len(bytesAt(att, 4)) != 32 ||
					len(bytesAt(att, 5)) != 32 ||
					string(bytesAt(att, 6)) != "eip712" ||
					len(bytesAt(att, 7)) != 65 ||
					scalarAt(att, 8) == 0 ||
					len(bytesAt(att, 9)) != 32 ||
					!bytes.Equal(attDig[:], bytesAt(rcpt, 11)) {
					return fmt.Errorf("%w: malformed or mismatched salted_generation_params_attestation", ErrDecode)
				}
			} else if hasKP || hasReceipt || hasAttest {
				return fmt.Errorf("%w: encrypted input key_package, delivery_receipt, and attestation are permitted only on chunk 0", ErrDecode)
			}
		}
	case "task.v1.StandingHandraiseV1":
		schemaVersion := scalarAt(fields, 1)
		encSupported := scalarAt(fields, 12) != 0
		recipientPubkey := bytesAt(fields, 13)
		if schemaVersion <= 1 && (len(fields[12]) > 0 || len(fields[13]) > 0) {
			return fmt.Errorf("%w: standing handraise schema 1 forbids encryption fields", ErrDecode)
		}
		if encSupported && !isValidP256Uncompressed(recipientPubkey) {
			return fmt.Errorf("%w: encrypted standing handraise requires valid 65-byte on-curve P-256 recipient_pubkey", ErrDecode)
		}
		if !encSupported && len(recipientPubkey) > 0 {
			return fmt.Errorf("%w: recipient_pubkey requires encryption_supported=true", ErrDecode)
		}
	case "task.v1.SelectedVerifierV1":
		if len(fields[4]) > 0 && !isValidP256Uncompressed(bytesAt(fields, 4)) {
			return fmt.Errorf("%w: SelectedVerifierV1 recipient_pubkey must be a valid 65-byte on-curve P-256 point", ErrDecode)
		}
	case "task.v1.VerifierHandraiseV1":
		if len(fields[14]) > 0 && !isValidP256Uncompressed(bytesAt(fields, 14)) {
			return fmt.Errorf("%w: VerifierHandraiseV1 recipient_pubkey must be a valid 65-byte on-curve P-256 point", ErrDecode)
		}
	case "nexus.v1.DispatchStreamBindingV1":
		if len(fields[1]) != 1 || fields[1][0].varint != StreamSchemaVersion || len(fields[6]) != 1 || len(fields[6][0].bytes) != StreamNonceSize {
			return fmt.Errorf("%w: stream binding requires schema 1 and a raw32 nonce", ErrDecode)
		}
	case "nexus.v1.DispatchStreamFrameV1":
		if len(fields[1]) != 1 || len(fields[1][0].bytes) != StreamNonceSize {
			return fmt.Errorf("%w: stream frame nonce must be raw32", ErrDecode)
		}
		cursor := uint64(0)
		if len(fields[2]) != 0 {
			cursor = fields[2][0].varint
		}
		var message uint32
		for number := range fields {
			if number >= 3 {
				message = number
			}
		}
		if message == 0 {
			return fmt.Errorf("%w: stream frame requires one message", ErrDecode)
		}
		control := message == 3 || message == 17 || message == 18
		if control && cursor != 0 || !control && cursor == 0 {
			return fmt.Errorf("%w: cursor zero is reserved for transport frames", ErrDecode)
		}
		if message == 3 {
			binding, err := decode("nexus.v1.DispatchStreamBindingV1", fields[3][0].bytes, 1)
			if err != nil {
				return err
			}
			if !bytes.Equal(fields[1][0].bytes, binding[6][0].bytes) {
				return fmt.Errorf("%w: frame and binding nonce differ", ErrDecode)
			}
		}
	}
	return nil
}
