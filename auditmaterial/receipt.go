package auditmaterial

import (
	"github.com/TrueOpen/wire/dispatch"
)

// DomainSignedMaterialReceiptV1 is the signing domain of
// task.v1.SignedMaterialReceiptV1.
const DomainSignedMaterialReceiptV1 = "TRUEOPEN_SIGNED_MATERIAL_RECEIPT_V1"

// ReceiptSchemaVersion is the only SignedMaterialReceiptV1 schema.
const ReceiptSchemaVersion = 1

// Receipt holds the signed fields of SignedMaterialReceiptV1 (1-11, 13, 14).
type Receipt struct {
	SchemaVersion             uint32
	ChainID                   string
	TaskID                    [32]byte
	MaterialBundleHash        [32]byte
	MaterialSizeBytes         uint64
	DCID                      string
	ReceivedHeightHint        uint64
	BuilderUnixMs             uint64
	IsReupload                bool
	BuilderOperatorAddress    string
	ServiceAuthorizationNonce uint64
	LockedVersionID           string
	AuditKeyFingerprint       [32]byte
}

// ReceiptSigningDigest is
//
//	H_FIELDS_V1("TRUEOPEN_SIGNED_MATERIAL_RECEIPT_V1",
//	  u32_be(schema_version), chain_id, task_id, material_bundle_hash,
//	  u64_be(material_size_bytes), dc_id, u64_be(received_height_hint),
//	  u64_be(builder_unix_ms), u8(is_reupload), builder_operator_address(20 raw),
//	  u64_be(service_authorization_nonce), locked_version_id,
//	  audit_key_fingerprint)
//
// It equals dispatch.SigningDigest("task.v1.SignedMaterialReceiptV1", raw) of
// the canonically encoded message.
func ReceiptSigningDigest(r Receipt) ([32]byte, error) {
	builder, err := dispatch.AddressBytes(r.BuilderOperatorAddress)
	if err != nil {
		return [32]byte{}, err
	}
	reupload := byte(0)
	if r.IsReupload {
		reupload = 1
	}
	return dispatch.HashFields(DomainSignedMaterialReceiptV1,
		dispatch.Uint32(r.SchemaVersion),
		[]byte(r.ChainID),
		r.TaskID[:],
		r.MaterialBundleHash[:],
		dispatch.Uint64(r.MaterialSizeBytes),
		[]byte(r.DCID),
		dispatch.Uint64(r.ReceivedHeightHint),
		dispatch.Uint64(r.BuilderUnixMs),
		[]byte{reupload},
		builder,
		dispatch.Uint64(r.ServiceAuthorizationNonce),
		[]byte(r.LockedVersionID),
		r.AuditKeyFingerprint[:],
	), nil
}
