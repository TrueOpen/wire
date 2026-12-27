package auditmaterial

import (
	"github.com/TrueOpen/wire/dispatch"
)

// DomainWorkerMaterialCommitmentV1 is the signing domain of
// task.v1.WorkerMaterialCommitmentV1.
const DomainWorkerMaterialCommitmentV1 = "TRUEOPEN_V1_MATERIAL_COMMITMENT_V1"

// CommitmentSchemaVersion is the only WorkerMaterialCommitmentV1 schema.
const CommitmentSchemaVersion = 1

// Commitment holds the signed fields of WorkerMaterialCommitmentV1 (1-8).
type Commitment struct {
	SchemaVersion             uint32
	ChainID                   string
	TaskID                    [32]byte
	WorkerOperatorAddress     string
	MaterialBundleHash        [32]byte
	MaterialSizeBytes         uint64
	AuditKeyFingerprint       [32]byte
	ServiceAuthorizationNonce uint64
}

// CommitmentSigningDigest is
//
//	H_FIELDS_V1("TRUEOPEN_V1_MATERIAL_COMMITMENT_V1",
//	  u32_be(schema_version), chain_id, task_id,
//	  worker_operator_address(20 raw), material_bundle_hash,
//	  u64_be(material_size_bytes), audit_key_fingerprint,
//	  u64_be(service_authorization_nonce))
//
// It equals dispatch.SigningDigest("task.v1.WorkerMaterialCommitmentV1", raw)
// of the canonically encoded message.
func CommitmentSigningDigest(c Commitment) ([32]byte, error) {
	worker, err := dispatch.AddressBytes(c.WorkerOperatorAddress)
	if err != nil {
		return [32]byte{}, err
	}
	return dispatch.HashFields(DomainWorkerMaterialCommitmentV1,
		dispatch.Uint32(c.SchemaVersion),
		[]byte(c.ChainID),
		c.TaskID[:],
		worker,
		c.MaterialBundleHash[:],
		dispatch.Uint64(c.MaterialSizeBytes),
		c.AuditKeyFingerprint[:],
		dispatch.Uint64(c.ServiceAuthorizationNonce),
	), nil
}
