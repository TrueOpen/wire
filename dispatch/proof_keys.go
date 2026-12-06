package dispatch

import (
	"bytes"
	"errors"
	"fmt"
)

// Service proof selectors use the service identity domains, never VRF identities.
const (
	ProofParticipantCortex  int32 = 1
	ProofParticipantBuilder int32 = 2
)

// ErrProofKeyUnavailable distinguishes absent/expired authority from a bad
// signature. Missing required chain facts must not be converted into guilt.
var ErrProofKeyUnavailable = errors.New("dispatch: proof key unavailable")

// ServiceProofSigner selects a signed generation. Zero nonce is used only by
// nonce-free current Builder transport; every signed dispatch nonce is positive.
type ServiceProofSigner struct {
	ParticipantType           int32
	OperatorAddress           string
	ServiceAuthorizationNonce uint64
}

// ProofKeyStatus describes proof eligibility, not live transaction permissions.
type ProofKeyStatus uint8

const (
	ProofKeyActive ProofKeyStatus = iota + 1
	ProofKeyRevoked
	ProofKeyPrevious
)

// ProofKeyBinding is resolved by role/operator/nonce from authoritative state.
// Only current and one previous generation are resolvable. Previous is proof-only.
type ProofKeyBinding struct {
	PublicKey                 []byte
	ServiceAuthorizationNonce uint64
	Status                    ProofKeyStatus
	PreviousRetiredHeight     uint64
	// Explicit emergency revoke only; zero for terminal-state revocation alone.
	// A rotated revoked key folds this into PreviousRetiredHeight instead.
	RevokedHeight uint64
}

// ProofKeyOptions supplies current/previous resolution from authoritative state.
// Resolution alone grants no live permission. A transport consumer such as
// VerifyBuilderSyncRequest additionally requires current ACTIVE authority.
type ProofKeyOptions struct {
	LookupProofKey func(ServiceProofSigner) (ProofKeyBinding, error)
	// Required for height-bounded order proofs; read from the signed
	// order, immutable accepted record, or the compensation claim's frozen
	// verified original order. Never substitute another ticket's accepted
	// record, a later live Session anchor, or a height inferred from a window.
	OrderEarliestSubmitHeight *uint64
	// Required alongside the order height for record/accept/reject proofs. Read
	// the verified ticket, immutable accepted state or frozen claim. A record's
	// own signed field cannot replace this associated context. Ticket and
	// ticket-bound message verifiers derive it from the actual ticket.
	TicketBoundChangeHeight *uint64
	// Optional for VerifyTicketBoundDispatchProof on DispatchInputResponseV1:
	// when true, requires key_package_hash (field 10) on EVERY chunk so a later
	// encrypted chunk cannot omit field 10 to bypass ticket input_hash checks.
	RequireEncryptedInput bool
}

func resolveProofKey(signer ServiceProofSigner, opts ProofKeyOptions) (ProofKeyBinding, error) {
	var empty ProofKeyBinding
	if signer.ParticipantType != ProofParticipantCortex && signer.ParticipantType != ProofParticipantBuilder || (signer.ServiceAuthorizationNonce == 0 && signer.ParticipantType != ProofParticipantBuilder) {
		return empty, fmt.Errorf("%w: invalid role or nonce", ErrProofKeyUnavailable)
	}
	if _, err := AddressBytes(signer.OperatorAddress); err != nil {
		return empty, err
	}
	if opts.LookupProofKey == nil {
		return empty, ErrProofKeyUnavailable
	}
	key, err := opts.LookupProofKey(signer)
	if err != nil {
		return empty, fmt.Errorf("%w: %w", ErrProofKeyUnavailable, err)
	}
	if key.ServiceAuthorizationNonce == 0 || signer.ServiceAuthorizationNonce != 0 && key.ServiceAuthorizationNonce != signer.ServiceAuthorizationNonce {
		return empty, fmt.Errorf("%w: generation mismatch", ErrProofKeyUnavailable)
	}
	switch key.Status {
	case ProofKeyActive, ProofKeyRevoked:
		if key.PreviousRetiredHeight != 0 {
			return empty, fmt.Errorf("%w: current key has a previous retirement height", ErrProofKeyUnavailable)
		}
		if key.Status == ProofKeyActive && key.RevokedHeight != 0 {
			return empty, fmt.Errorf("%w: active key has a revoke height", ErrProofKeyUnavailable)
		}
	case ProofKeyPrevious:
		if signer.ServiceAuthorizationNonce == 0 || key.PreviousRetiredHeight == 0 || key.RevokedHeight != 0 {
			return empty, fmt.Errorf("%w: previous key requires a signed nonce and retirement height", ErrProofKeyUnavailable)
		}
	default:
		return empty, fmt.Errorf("%w: ineligible binding", ErrProofKeyUnavailable)
	}
	return key, nil
}

// VerifyServiceProofSignature verifies a fact with its resolved proof key.
// Callers must separately validate the fact's scope and admission
// window; successful cryptography never authorizes a new live submission.
func VerifyServiceProofSignature(signer ServiceProofSigner, digest [32]byte, signature []byte, opts ProofKeyOptions) error {
	_, err := verifyServiceProofSignature(signer, digest, signature, opts)
	return err
}

func verifyServiceProofSignature(signer ServiceProofSigner, digest [32]byte, signature []byte, opts ProofKeyOptions) (ProofKeyBinding, error) {
	key, err := resolveProofKey(signer, opts)
	if err != nil {
		return ProofKeyBinding{}, err
	}
	if err = VerifyDigestSignature(key.PublicKey, digest[:], signature); err != nil {
		return ProofKeyBinding{}, err
	}
	return key, nil
}

// VerifyDispatchProof resolves the signer from the exact signed dispatch
// material. Previous/revoked cutoffs use max(order ESH, ticket bound height);
// handraise roots use their own root_height, independently of any order.
// Record/accept/reject callers provide both original heights in opts; a record
// cannot substitute its own binding height for its ticket or claim's context.
// Submitter authorization and live traffic separately require current authority.
// DispatchResultHeaderV1 is signed by its winner ticket's Builder and checked
// against that ticket's chain; relayed copies keep their original signed bytes.
// Its signed nonce may not precede the winner ticket's nonce. Verifying a header
// authenticates only its signer: the embedded winner ticket and accept are not
// verified here, and a consumer verifies both separately before trusting who won.
func VerifyDispatchProof(chainID, name string, raw []byte, opts ProofKeyOptions) error {
	role := ProofParticipantBuilder
	var operatorField, nonceField, signatureField uint32
	memberField, ticketField := uint32(0), uint32(0)
	switch name {
	case "task.v1.SignedHandraiseRootV1":
		operatorField, nonceField, signatureField = 2, 9, 7
	case "task.v1.DispatchTicketV1":
		operatorField, nonceField, signatureField = 7, 27, 25
	case "task.v1.DispatchRecordV1":
		operatorField, nonceField, signatureField = 7, 22, 20
	case "task.v1.DispatchAcceptV1":
		role, memberField, nonceField, signatureField = ProofParticipantCortex, 6, 7, 8
	case "task.v1.DispatchRejectV1":
		role, memberField, nonceField, signatureField = ProofParticipantCortex, 6, 7, 9
	case "task.v1.VerifierHandraiseV1":
		role, memberField, nonceField, signatureField = ProofParticipantCortex, 9, 11, 13
	case "task.v1.InputReadyAckV1":
		role, operatorField, nonceField, signatureField = ProofParticipantCortex, 6, 7, 8
	case "task.v1.InputUnavailableClaimV1":
		role, operatorField, nonceField, signatureField = ProofParticipantCortex, 6, 7, 11
	case "task.v1.BuilderInputKeyDeliveryReceiptV1":
		operatorField, nonceField, signatureField = 8, 9, 10
	case "task.v1.VerifierKeyPackageManifestV1":
		role, operatorField, nonceField, signatureField = ProofParticipantCortex, 6, 7, 9
	case "task.v1.BuilderKeyPackageReceiptV1":
		operatorField, nonceField, signatureField = 7, 9, 10
	case "nexus.v1.DispatchOfferNoticeV1":
		operatorField, nonceField, signatureField = 7, 8, 9
	case "nexus.v1.DispatchResultHeaderV1":
		ticketField, nonceField, signatureField = 2, 6, 5
	default:
		return fmt.Errorf("unsupported dispatch proof %s", name)
	}
	d, err := decode(name, raw, 0)
	if err != nil {
		return err
	}
	nonce := scalarAt(d, nonceField)
	scope, scopeName := d, name
	if ticketField != 0 {
		if len(d[ticketField]) != 1 {
			return fmt.Errorf("%w: missing winner ticket", ErrDecode)
		}
		scopeName = dispatchTicketMessage
		if scope, err = decode(scopeName, d[ticketField][0].bytes, 1); err != nil {
			return err
		}
		operatorField = fieldNumber(scopeName, "builder_address")
		if err = requireNotBeforeTicket(nonce, scope); err != nil {
			return err
		}
	}
	if chainID == "" || string(bytesAt(scope, fieldNumber(scopeName, "chain_id"))) != chainID {
		return fmt.Errorf("%w: proof chain mismatch", ErrEvidence)
	}
	operator := string(bytesAt(scope, operatorField))
	if memberField != 0 {
		if len(d[memberField]) != 1 {
			return fmt.Errorf("%w: missing proof signer", ErrDecode)
		}
		member, e := decode("task.v1.CandidateMemberRefV1", d[memberField][0].bytes, 1)
		if e != nil {
			return e
		}
		operator = string(bytesAt(member, 4))
	}
	digest, err := SigningDigest(name, raw)
	if err != nil {
		return err
	}
	return verifySignedGeneration(ServiceProofSigner{role, operator, nonce}, digest, bytesAt(d, signatureField), opts, dispatchProofHeight(scopeName, scope, opts))
}

// dispatchProofHeight keeps all dispatch entry points on the same cutoff rule.
// A nil height fails closed only when the selected key requires a cutoff.
func dispatchProofHeight(name string, material decoded, opts ProofKeyOptions) *uint64 {
	switch name {
	case "task.v1.SignedHandraiseRootV1":
		height := scalarAt(material, fieldNumber(name, "root_height"))
		return &height
	case dispatchTicketMessage:
		bound := scalarAt(material, fieldNumber(name, "bound_change_height"))
		return boundOrderHeight(opts.OrderEarliestSubmitHeight, &bound)
	case "task.v1.DispatchRecordV1", "task.v1.DispatchAcceptV1", "task.v1.DispatchRejectV1",
		"task.v1.InputReadyAckV1", "task.v1.InputUnavailableClaimV1",
		"task.v1.BuilderInputKeyDeliveryReceiptV1", "nexus.v1.DispatchOfferNoticeV1":
		return boundOrderHeight(opts.OrderEarliestSubmitHeight, opts.TicketBoundChangeHeight)
	default:
		return opts.OrderEarliestSubmitHeight
	}
}

func boundOrderHeight(earliest, bound *uint64) *uint64 {
	if earliest == nil || bound == nil {
		return nil
	}
	height := max(*earliest, *bound)
	return &height
}

const dispatchTicketMessage = "task.v1.DispatchTicketV1"

// fieldNumber resolves a field by name from the pinned table, so a projection
// never reads another message's field number by accident.
func fieldNumber(message, field string) uint32 {
	for number, spec := range protoTables[message] {
		if spec.name == field {
			return number
		}
	}
	panic("dispatch: unknown field " + message + "." + field)
}

// requireNotBeforeTicket rejects a retained message whose signed generation is
// older than its ticket's. Rotation only advances the nonce and the Builder
// never signs these messages before the ticket, so an older generation can only
// be a retired key signing for a ticket issued under a newer one.
func requireNotBeforeTicket(nonce uint64, ticket decoded) error {
	ticketNonce := scalarAt(ticket, fieldNumber(dispatchTicketMessage, "service_authorization_nonce"))
	if ticketNonce == 0 || nonce < ticketNonce {
		return fmt.Errorf("%w: signed generation precedes its dispatch ticket", ErrProofKeyUnavailable)
	}
	return nil
}

// VerifyTicketBoundDispatchProof verifies a retained Builder stream message
// that names its attempt only by dispatch_ticket_hash: DispatchInputResponseV1,
// DispatchRevokeV1 or RecordResultNoticeV1. ticket is the raw
// task.v1.DispatchTicketV1 whose signing digest must equal dispatch_ticket_hash.
// That hash pins the ticket's chain_id, builder_address and nonce, which fix the
// expected chain, the signer and the oldest admissible generation; the ticket
// signature is outside its projection, so this function does not need a
// pre-verified ticket. The caller must guarantee that OrderEarliestSubmitHeight
// comes from the order this ticket belongs to. The message's own signed nonce,
// never older than the ticket's, selects current or previous exactly as
// VerifyDispatchProof does. Retained messages keep their original signed bytes
// across reconnect and cutover.
func VerifyTicketBoundDispatchProof(chainID, name string, raw, ticket []byte, opts ProofKeyOptions) error {
	var hashField, nonceField, signatureField uint32
	switch name {
	case "nexus.v1.DispatchInputResponseV1":
		hashField, nonceField, signatureField = 2, 9, 8
	case "nexus.v1.DispatchRevokeV1":
		hashField, nonceField, signatureField = 2, 6, 4
	case "nexus.v1.RecordResultNoticeV1":
		hashField, nonceField, signatureField = 1, 6, 5
	default:
		return fmt.Errorf("unsupported ticket-bound dispatch proof %s", name)
	}
	d, err := decode(name, raw, 0)
	if err != nil {
		return err
	}
	t, err := decode(dispatchTicketMessage, ticket, 0)
	if err != nil {
		return err
	}
	if chainID == "" || string(bytesAt(t, fieldNumber(dispatchTicketMessage, "chain_id"))) != chainID {
		return fmt.Errorf("%w: proof chain mismatch", ErrEvidence)
	}
	ticketHash, err := SigningDigest(dispatchTicketMessage, ticket)
	if err != nil {
		return err
	}
	if !bytes.Equal(ticketHash[:], bytesAt(d, hashField)) {
		return fmt.Errorf("%w: message names another dispatch ticket", ErrEvidence)
	}
	if name == "nexus.v1.DispatchInputResponseV1" {
		if !bytes.Equal(bytesAt(d, 1), bytesAt(t, fieldNumber(dispatchTicketMessage, "task_id"))) {
			return fmt.Errorf("%w: DispatchInputResponseV1 task_id differs from ticket", ErrEvidence)
		}
		// Encrypted orders carry key_package_hash (field 10) on EVERY chunk;
		// verify input_hash against the ticket on every encrypted chunk (and
		// consumers of plaintext chunks must also enforce order payload_mode
		// and input_hash).
		if opts.RequireEncryptedInput && len(d[10]) == 0 {
			return fmt.Errorf("%w: encrypted DispatchInputResponseV1 requires key_package_hash on every chunk", ErrEvidence)
		}
		if len(d[10]) > 0 && !bytes.Equal(bytesAt(d, 3), bytesAt(t, fieldNumber(dispatchTicketMessage, "input_hash"))) {
			return fmt.Errorf("%w: encrypted DispatchInputResponseV1 input_hash differs from ticket", ErrEvidence)
		}
		if len(d[13]) == 1 {
			att, err := decode("task.v1.SaltedGenerationParamsAttestationV1", bytesAt(d, 13), 1)
			if err != nil {
				return err
			}
			if string(bytesAt(att, 2)) != chainID || !bytes.Equal(bytesAt(att, 9), bytesAt(t, fieldNumber(dispatchTicketMessage, "task_hash"))) {
				return fmt.Errorf("%w: encrypted DispatchInputResponseV1 attestation chain_id or order_digest differs from ticket", ErrEvidence)
			}
		}
	}
	nonce := scalarAt(d, nonceField)
	if err = requireNotBeforeTicket(nonce, t); err != nil {
		return err
	}
	digest, err := SigningDigest(name, raw)
	if err != nil {
		return err
	}
	operator := string(bytesAt(t, fieldNumber(dispatchTicketMessage, "builder_address")))
	height := dispatchProofHeight(dispatchTicketMessage, t, opts)
	if err = verifySignedGeneration(ServiceProofSigner{ProofParticipantBuilder, operator, nonce}, digest, bytesAt(d, signatureField), opts, height); err != nil {
		return err
	}
	if name == "nexus.v1.DispatchInputResponseV1" && len(d[12]) == 1 {
		rcptRaw := bytesAt(d, 12)
		rcpt, err := decode("task.v1.BuilderInputKeyDeliveryReceiptV1", rcptRaw, 1)
		if err != nil {
			return err
		}
		if scalarAt(rcpt, 1) != 1 || string(bytesAt(rcpt, 2)) != chainID || string(bytesAt(rcpt, 8)) != operator {
			return fmt.Errorf("%w: delivery_receipt schema, chain, or Builder mismatch", ErrEvidence)
		}
		rcptNonce := scalarAt(rcpt, 9)
		if err = requireNotBeforeTicket(rcptNonce, t); err != nil {
			return err
		}
		rcptDigest, err := SigningDigest("task.v1.BuilderInputKeyDeliveryReceiptV1", rcptRaw)
		if err != nil {
			return err
		}
		if err = verifySignedGeneration(ServiceProofSigner{ProofParticipantBuilder, operator, rcptNonce}, rcptDigest, bytesAt(rcpt, 10), opts, height); err != nil {
			return err
		}
	}
	// Note: for DispatchInputResponseV1, consumers MUST additionally enforce
	// SignedOrderV2.order.payload_mode (requiring key_package_hash/key_package/
	// delivery_receipt on PAYLOAD_MODE_V1_ENCRYPTED chunk 0 and forbidding them
	// on PAYLOAD_MODE_V1_PLAINTEXT).
	return nil
}

// VerifyDispatchStreamBinding authenticates the live DispatchStreamBindingV1
// that opens a stream: this chain, the receiving Builder, and the Cortex
// signature by the current ACTIVE key named by its nonce. Revoked, previous and
// pending keys never authorize it. The binding is checked once per connection,
// so the receiving Builder must close an established stream when that key is no
// longer the Cortex's current ACTIVE key. The consumer additionally enforces
// one use per stream_nonce and the frame-level nonce echo.
func VerifyDispatchStreamBinding(chainID, builderOperator string, raw []byte, opts ProofKeyOptions) error {
	const name = "nexus.v1.DispatchStreamBindingV1"
	d, err := decode(name, raw, 0)
	if err != nil {
		return err
	}
	if chainID == "" || string(bytesAt(d, fieldNumber(name, "chain_id"))) != chainID || string(bytesAt(d, fieldNumber(name, "builder_operator"))) != builderOperator {
		return fmt.Errorf("%w: binding chain or Builder mismatch", ErrEvidence)
	}
	if _, err = AddressBytes(builderOperator); err != nil {
		return err
	}
	digest, err := SigningDigest(name, raw)
	if err != nil {
		return err
	}
	signer := ServiceProofSigner{ProofParticipantCortex, string(bytesAt(d, fieldNumber(name, "cortex_operator"))), scalarAt(d, fieldNumber(name, "service_authorization_nonce"))}
	key, err := verifyServiceProofSignature(signer, digest, bytesAt(d, fieldNumber(name, "service_signature")), opts)
	if err != nil {
		return err
	}
	if key.Status != ProofKeyActive {
		return fmt.Errorf("%w: stream binding requires current ACTIVE authority", ErrProofKeyUnavailable)
	}
	return nil
}

// verifySignedGeneration applies one strict height cutoff to a signed generation.
// Explicitly revoked current keys use RevokedHeight; previous uses the clipped
// retirement height. Other current keys have no proof-height cutoff. It is not
// the only proof rule: VerifyServiceProofSignature, and the OPEN_VERIFY and
// VERIFIER_ASSIGNMENT_NOTIFY evidence in VerifyBuilderEvidenceV2 built on it,
// resolve previous without this bound; that path's window comes from the Task
// responsibility nonce and the evidence admissibility window.
func verifySignedGeneration(signer ServiceProofSigner, digest [32]byte, signature []byte, opts ProofKeyOptions, height *uint64) error {
	if signer.ServiceAuthorizationNonce == 0 {
		return fmt.Errorf("%w: signed proof nonce must be positive", ErrProofKeyUnavailable)
	}
	key, err := resolveProofKey(signer, opts)
	if err != nil {
		return err
	}
	cutoff := key.RevokedHeight
	if key.Status == ProofKeyPrevious {
		cutoff = key.PreviousRetiredHeight
	}
	if cutoff != 0 && (height == nil || *height >= cutoff) {
		return fmt.Errorf("%w: proof height must precede its key cutoff", ErrProofKeyUnavailable)
	}
	return VerifyDigestSignature(key.PublicKey, digest[:], signature)
}
