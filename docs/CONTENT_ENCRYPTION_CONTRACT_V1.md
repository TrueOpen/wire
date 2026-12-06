# Content Encryption and Anchor Audit Encryption Contract (V1)

Status: additive contract. Nothing in this document takes effect until governance
activates `TaskParamsV1.evidence.encryption_activation_height` and configures
positive values in `TaskParamsV1.encryption`. Plaintext orders
(`PAYLOAD_MODE_V1_PLAINTEXT`) remain unchanged and default. Image and video
orders currently accept plaintext only and are outside the scope of this
contract.

## 1. Suite and Key Encoding

Every encrypted task (`TaskOrderV3.payload_mode = PAYLOAD_MODE_V1_ENCRYPTED`)
uses a single fixed RFC 9180 HPKE suite with no negotiation:

| Component | Selection | RFC 9180 ID |
|---|---|---|
| Mode | `mode_base` | `0x00` |
| KEM | `DHKEM(P-256, HKDF-SHA256)` | `0x0010` |
| KDF | `HKDF-SHA256` | `0x0001` |
| AEAD | `AES-256-GCM` | `0x0002` |

- **Symmetric object keys**: 32 cryptographically random bytes generated per
  object (`INPUT`, `OUTPUT`, Worker A-level evidence, Worker B-level evidence,
  Verifier evidence, per-task `ANCHOR_MATERIAL`, per-epoch `ANCHOR_EPOCH`). Keys
  are never shared across objects or derived from a task master key.
- **Recipient public keys (`pkR`) and HPKE encapsulated keys (`enc`)**: exact
  65-byte uncompressed SEC1 P-256 points (`0x04 || X || Y`, big-endian 32-byte
  coordinates), verified on the NIST P-256 curve and not the point at infinity.
- **Recipient private keys (`skR`)**: 32-byte big-endian P-256 scalars in
  `[1, n - 1]`. Worker, Verifier, and consensus-validator recipient keys are
  distinct from every secp256k1/wallet/service signing key; the User's
  per-order P-256 `user_recipient_pubkey` is distinct from the user's
  wallet/session signing keys and is used strictly for HPKE output encryption,
  the domain-separated P-256 Schnorr proof of possession in
  `InputKeyDeliveryAuthorizationV1` (`TRUEOPEN_INPUT_KEY_DELIVERY_AUTH_V1`),
  and the Chaum-Pedersen `SharedSecretProofV1` DLEQ proof in
  `MsgSubmitOutputKeyComplaint` (`TRUEOPEN_SHARED_SECRET_DLEQ_V1`).
- **Plaintext sentinels**: on plaintext orders, every fixed-width reserved
  key commitment and `ciphertext_output_root` field (`TaskOrderV3`,
  `InferReceiptV3`, `OutputStreamHeaderV2`) is 32 zero bytes, every
  `recipient_pubkey` field is empty, and every `optional` encryption field
  (`DispatchInputResponseV1.key_package_hash`, `key_package`, `delivery_receipt`,
  `OutputStreamHeaderV2.output_key_package`, `SubscribeOutputResponse` /
  `TaskDataObjectMetadataV1` / `BuilderSyncOutputV1` `output_stream_header` and
  `output_key_package`, `MsgSubmitAnchorProof.key_package_manifest`) MUST be
  absent (never encoded as 32 zero bytes). On encrypted orders, no key
  commitment may be all-zero (regenerate the key if a digest is all-zero).

## 2. Key Commitments

Every 32-byte symmetric key is committed via `TRUEOPEN_DATA_KEY_COMMITMENT_V1`:

```text
key_commitment = H_FIELDS_V1("TRUEOPEN_DATA_KEY_COMMITMENT_V1",
  chain_id        : string,
  key_usage       : uint32_be(KeyUsageV1),
  evidence_kind   : uint32_be(shared.v1.EvidenceKind), // 0 for INPUT / OUTPUT
  data_key        : bytes32)
```

`KeyUsageV1` assignments:

| Value | Name | `evidence_kind` | Scope |
|---:|---|---:|---|
| 1 | `KEY_USAGE_V1_INPUT` | `0` | Task input object (`TaskOrderV3.input_key_commitment`) |
| 2 | `KEY_USAGE_V1_OUTPUT` | `0` | Output frame stream (`InferReceiptV3.output_key_commitment`) |
| 3 | `KEY_USAGE_V1_WORKER_EVIDENCE` | `1` or `4` | Worker B-level (`1`) or A-level (`4`) evidence bundle |
| 4 | `KEY_USAGE_V1_VERIFIER_EVIDENCE` | `2` | Verifier evidence bundle (`ResultReceiptV3.verifier_evidence_key_commitment`) |
| 5 | `KEY_USAGE_V1_ANCHOR_MATERIAL` | `5` | Per-task anchor opening, `anchor_commit`, two-step list, and input copy (`MsgSubmitAnchorOpening.material_key_commitment`) |
| 6 | `KEY_USAGE_V1_ANCHOR_EPOCH` | `5` | Per-epoch proof package, epoch manifest, and wrapped member material keys (`MsgSubmitAnchorProof.epoch_key_commitment`) |

## 3. HPKE Key Packages and Ephemeral Proof of Possession

Each `KeyPackageV1` seals exactly one 32-byte symmetric key for one recipient:

```text
(enc, ciphertext) = HPKE_SealBase(
  pkR  = recipient_pubkey,
  info = context_digest,
  aad  = "",
  pt   = data_key)
```

where `len(enc) == 65` and `len(ciphertext) == 48` (32-byte key + 16-byte GCM
tag).

### 3.1 Encapsulation Context (`info`)

Verifiers always recompute `context_digest` locally from authoritative protocol
or chain state and never trust a caller-supplied value.

- **Task-scoped packages** (`INPUT`, `OUTPUT`, `WORKER_EVIDENCE`,
  `VERIFIER_EVIDENCE`):

```text
context_digest = H_FIELDS_V1("TRUEOPEN_KEY_PACKAGE_CONTEXT_V1",
  chain_id                 : string,
  task_id                  : bytes32,
  dispatch_ticket_hash     : bytes32, // target attempt ticket for INPUT (round 0); winner ticket for User OUTPUT (round 0); ZERO32 for verification rounds (verify_round >= 1, including Verifier OUTPUT, WORKER_EVIDENCE, VERIFIER_EVIDENCE)
  key_usage                : uint32_be(KeyUsageV1),
  evidence_kind            : uint32_be(shared.v1.EvidenceKind),
  verify_round             : uint32_be, // 0 for INPUT and User OUTPUT; >= 1 for verification rounds (including Verifier OUTPUT)
  sender_kind              : uint32_be(EncryptionParticipantKindV1),
  sender_address           : raw20,
  recipient_kind           : uint32_be(EncryptionParticipantKindV1),
  recipient_address        : raw20,
  recipient_pubkey         : bytes65,
  key_commitment           : bytes32)
```

- **Anchor-audit epoch packages** (`ANCHOR_EPOCH`):

```text
context_digest = H_FIELDS_V1("TRUEOPEN_ANCHOR_EPOCH_KEY_CONTEXT_V1",
  chain_id                 : string,
  worker_operator_address  : raw20,
  epoch_key_commitment     : bytes32,
  recipient_scope_kind     : uint32_be(AnchorRecipientScopeKindV1),
  recipient_set_height     : uint64_be, // validator snapshot height or panel assignment_height
  epoch_manifest_hash      : bytes32,
  panel_round              : uint32_be, // 0 in VALIDATOR_SET mode; >= 1 in VERIFIER_PANEL mode
  recipient_address        : raw20,     // decoded Bech32 payload (valoper or account)
  recipient_pubkey         : bytes65)
```

### 3.2 Ephemeral Key-Prefixed P-256 Schnorr PoP

To prevent intermediaries from substituting ciphertexts onto an existing `enc`
to trick a recipient into revealing a shared secret, every `KeyPackageV1` carries
a 97-byte key-prefixed P-256 Schnorr signature `R || s` under the ephemeral
private key `skE` corresponding to `enc = skE * G`:

1. Choose a fresh cryptographically random secret nonce `k` in `[1, n - 1]` per
   signature (never reuse `k` across messages or retries); compute `R = k * G`
   (65-byte uncompressed SEC1).
2. Compute challenge scalar:
   ```text
   e = uint256_be(H_FIELDS_V1("TRUEOPEN_KEY_PACKAGE_POP_V1",
     enc, R, ciphertext, recipient_pubkey, context_digest)) mod n
   ```
   Reject and re-draw `k` if `e == 0`.
3. Compute `s = (k + e * skE) mod n` (exact 32-byte big-endian; require
   `0 < s < n`).
4. `ephemeral_pop_signature = R || s` (97 bytes).

Anyone verifies a package without secrets by checking:
1. `len(ephemeral_pop_signature) == 97`, `len(ciphertext) == 48`,
   `len(context_digest) == 32`.
2. `enc`, `R`, and `recipient_pubkey` are valid 65-byte uncompressed SEC1 points
   (`0x04 || X || Y`, coordinates `< p`, on NIST P-256, not infinity).
3. `s = ephemeral_pop_signature[65:97]` is an exact 32-byte big-endian scalar
   satisfying `0 < s < n`.
4. Recomputed `e != 0` and `s * G == R + e * enc`.

A package failing PoP verification or context binding is rejected as malformed
without disclosing any shared secret.

Canonical package digest:

```text
key_package_hash = H_FIELDS_V1("TRUEOPEN_KEY_PACKAGE_V1",
  enc, ciphertext, recipient_pubkey, context_digest, ephemeral_pop_signature)
```

### 3.3 Shared-Secret DLEQ Proof (`SharedSecretProofV1`)

When a package's `ephemeral_pop_signature` and `context_digest` verify, but HPKE
opening fails or yields a key mismatching the committed `key_commitment`, the
recipient proves the package's ECDH shared point `dh_point = skR * enc` using a
P-256 Chaum-Pedersen DLEQ proof without revealing `skR`:

1. Choose a fresh cryptographically random secret nonce `w` in `[1, n - 1]` per
   proof (never reuse `w`); compute `A = w * G` (`commitment_g`) and
   `B = w * enc` (`commitment_enc`), both 65-byte uncompressed SEC1.
2. Compute challenge scalar:
   ```text
   c = uint256_be(H_FIELDS_V1("TRUEOPEN_SHARED_SECRET_DLEQ_V1",
     chain_id, recipient_pubkey, enc, dh_point, commitment_g,
     commitment_enc, context_digest)) mod n
   ```
   Require `c != 0` (re-draw `w` if `c == 0`).
3. Compute `z = (w + c * skR) mod n` (`response_scalar`, exact 32-byte
   big-endian, `0 < z < n`).

On-chain and Builder verifiers check:
1. All five P-256 points (`recipient_pubkey`, `enc`, `dh_point`, `commitment_g`,
   `commitment_enc`) are valid 65-byte uncompressed SEC1 curve points (not
   infinity), `len(response_scalar) == 32` with `0 < z < n`, and
   `len(context_digest) == 32`.
2. Recomputed challenge `c != 0`, `z * G == commitment_g + c * recipient_pubkey`,
   and `z * enc == commitment_enc + c * dh_point`.
3. Extract the 32-byte RFC 9180 P-256 DHKEM `dh` coordinate `dh = dh_point[1:33]`,
   run RFC 9180 `ExtractAndExpand(dh, enc || recipient_pubkey)` and
   `KeyScheduleBase(shared_secret, context_digest)`, and open `ciphertext` with
   AES-256-GCM (`aad = ""`).
4. Compare the opened 32-byte key against `TRUEOPEN_DATA_KEY_COMMITMENT_V1`.

Recipients must NEVER publish a `SharedSecretProofV1` for a package whose
`ephemeral_pop_signature` failed verification.

## 4. AES-256-GCM Object and Output-Frame Encryption

### 4.1 Segmented Data Objects

Large objects (encrypted input, evidence artifacts, encrypted evidence
manifests, anchor material files, and anchor epoch files) are split into
segments of protocol constant `S = 65,536` bytes. An empty plaintext produces
exactly 1 segment of length 0 (16-byte tag only). Thus the ciphertext length for
any plaintext of length `P` bytes is exact and deterministic:
`P + 16 * max(1, ceil(P / 65536))`.

For **task-scoped objects** (`INPUT`, `WORKER_EVIDENCE`, `VERIFIER_EVIDENCE`,
`ANCHOR_MATERIAL`):

```text
segment_i  = plaintext[i * S : min((i + 1) * S, len(plaintext))]
nonce_i    = uint32_be(artifact_index) || uint64_be(i)   // 12 bytes
aad_i      = H_FIELDS_V1("TRUEOPEN_DATA_SEGMENT_AAD_V1",
               chain_id       : string,
               session_id     : bytes32,
               task_id        : bytes32,
               key_usage      : uint32_be(KeyUsageV1),
               evidence_kind  : uint32_be(shared.v1.EvidenceKind),
               artifact_id    : string,
               segment_index  : uint64_be(i),
               is_final       : bool)                    // 1 byte: 0x00 or 0x01
ciphertext = seg_0 || tag_0 || ... || seg_last || tag_last
```

For **epoch-shared anchor-audit objects** (`ANCHOR_EPOCH`: `epoch_manifest` and
`proof_package`, which may span member tasks from different sessions), the AAD
uses dedicated domain `TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1` with no per-task
`session_id` or `task_id`:

```text
nonce_i     = uint32_be(artifact_index) || uint64_be(i)  // 12 bytes
epoch_aad_i = H_FIELDS_V1("TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1",
                chain_id                : string,
                worker_operator_address : raw20,
                epoch_key_commitment    : bytes32,
                artifact_index          : uint32_be,     // 0 = epoch_manifest, 1 = proof_package
                segment_index           : uint64_be(i),
                is_final                : bool)          // 1 byte: 0x00 or 0x01
```

`artifact_index` partition per symmetric key:

| Key usage | AAD domain | `artifact_index` | Object |
|---|---|---:|---|
| `INPUT` | `TRUEOPEN_DATA_SEGMENT_AAD_V1` | `0` | Canonical serialized `EncryptedInputEnvelopeV1` (`artifact_id = ""`) |
| `WORKER_EVIDENCE` / `VERIFIER_EVIDENCE` | `TRUEOPEN_DATA_SEGMENT_AAD_V1` | `0, 1, ...` | Artifacts in canonical manifest order; `0xFFFFFFFF` for encrypted manifest |
| `ANCHOR_MATERIAL` | `TRUEOPEN_DATA_SEGMENT_AAD_V1` | `0` | `anchor_commit` file (`artifact_id = "anchor_commit"`; immutable once receipt accepted) |
| `ANCHOR_MATERIAL` | `TRUEOPEN_DATA_SEGMENT_AAD_V1` | `1` | Two-step per-row `commitment_list` file (`artifact_id = "commitment_list"`; immutable once list accepted, `sampling_mode == 1`) |
| `ANCHOR_MATERIAL` | `TRUEOPEN_DATA_SEGMENT_AAD_V1` | `2` | On-time `opening` file (`artifact_id = "anchor_opening:0"`; includes sampled row openings, salts, and `SaltedGenerationParamsForwardingV1`) |
| `ANCHOR_MATERIAL` | `TRUEOPEN_DATA_SEGMENT_AAD_V1` | `3` | Late resubmission `opening` file (`artifact_id = "anchor_opening:1"`; used only on late attempt 1 so `K_mat` stays immutable and `anchor_commit` / `commitment_list` remain decryptable) |
| `ANCHOR_MATERIAL` | `TRUEOPEN_DATA_SEGMENT_AAD_V1` | `4` | Registered request input plaintext copy (`artifact_id = "input_copy"`; when required by profile) |
| `ANCHOR_EPOCH` | `TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1` | `0` | Canonical serialized `AnchorEpochManifestV1` (`epoch_manifest`, carrying `proof_plaintext_hash`, `proof_plaintext_size_bytes`, and sorted `member_task_ids`) |
| `ANCHOR_EPOCH` | `TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1` | `1` | `proof_package` (encrypted together with all stats and activation rows) |
| `ANCHOR_EPOCH` | `TRUEOPEN_ANCHOR_MATERIAL_KEY_WRAP_AAD_V1` | `2` | Per-member on-chain 48-byte `wrapped_material_key` (`nonce = uint32_be(2) \|\| uint64_be(member_index)`, where `member_index` is the 0-based index in frozen ascending `member_task_ids`) |

For each member task in a frozen encrypted anchor epoch (`member_index = 0` for
`MsgSubmitAnchorProof.task_id`, `member_index = 1..k-1` for
`additional_epoch_members` in strictly ascending raw 32-byte `task_id` order),
the Worker wraps that member's 32-byte `K_mat` into a 48-byte AES-256-GCM
ciphertext stored directly on chain in `AnchorAuditState.wrapped_material_key`
(never inside the opaque `AnchorEpochManifestV1` DA file, so an unjoined task's
`K_mat` can never be disclosed on `K_epoch` release):

```text
wrap_nonce_j = uint32_be(2) || uint64_be(member_index)  // 12 bytes
wrap_aad_j   = H_FIELDS_V1("TRUEOPEN_ANCHOR_MATERIAL_KEY_WRAP_AAD_V1",
                 chain_id                : string,
                 worker_operator_address : raw20,
                 epoch_key_commitment    : bytes32,
                 task_id                 : bytes32,
                 material_key_commitment : bytes32,
                 member_index            : uint32_be)
wrapped_material_key = AES_256_GCM_Seal(K_epoch, wrap_nonce_j, wrap_aad_j, K_mat) // 48 bytes
```

### 4.2 Output Stream Frames and Ciphertext Output MMR

Each output chunk frame `seq` (0-indexed) is encrypted independently under
`K_out`:

```text
nonce_seq = uint32_be(0) || uint64_be(seq)   // 12 bytes
aad_seq   = H_FIELDS_V1("TRUEOPEN_OUTPUT_FRAME_AAD_V1",
              chain_id             : string,
              task_id              : bytes32,
              dispatch_ticket_hash : bytes32,
              stream_instance      : uint32_be, // fixed 1 in V1
              seq                  : uint64_be)
```

On `PAYLOAD_MODE_V1_ENCRYPTED`, the streaming MMR uses the shared `MMR_ROOT_V1`
primitive (`testdata/v1/shared/mmr_primitive_v1.json`) under domain
`TRUEOPEN_CIPHERTEXT_OUTPUT_MMR_V1`:

- Leaf at index `seq`: `TRUEOPEN_MMR_LEAF_V1` with domain
  `"TRUEOPEN_CIPHERTEXT_OUTPUT_MMR_V1"`, index `seq`, and exact encrypted frame
  bytes `ciphertext_frame` (plaintext chunk bytes + 16-byte GCM tag; an empty
  output produces 1 frame of 16 bytes at `seq = 0`, never the empty MMR).
- Internal nodes and right-to-left peak bagging use `TRUEOPEN_MMR_NODE_V1` with
  domain `"TRUEOPEN_CIPHERTEXT_OUTPUT_MMR_V1"`.
- `InferReceiptV3.output_hash` MUST equal `InferReceiptV3.ciphertext_output_root`
  (and `OutputFinV1.output_mmr_root`) and `InferReceiptV3.output_size_bytes`
  MUST equal the total byte length of the encrypted output frames so no
  plaintext output fingerprint appears on chain. Plaintext output hash and size
  remain encrypted inside the A-level evidence bundle (`K_token`).
- The Builder relays `OutputStreamHeaderProofV1` and `KeyPackageV1`
  (`output_key_package`) to the SDK on `SubscribeOutputResponse`,
  `ResumeOutputResponse`, and `TaskDataObjectMetadataV1`, and replicates both to
  peer Builders on `BuilderSyncOutputV1`.
- In `MsgSubmitOutputKeyComplaint`, `CiphertextFrameProofV1` proves inclusion of
  `ciphertext_frame` at `seq` using `subtree_siblings` (bottom-up siblings
  within the peak subtree containing `seq`, whose height `h` and bit path are
  derived deterministically from `InferReceiptState.output_leaf_count` and `seq`)
  and `other_peaks` (remaining peaks left-to-right).

### 4.3 Nonce Retry Discipline and Plaintext Length Metadata Boundary

Because nonces are deterministic counters (`uint32_be(artifact_index) ||
uint64_be(i)`):

1. Idempotent transport retry is safe ONLY when retransmitting the exact stored
   ciphertext bytes, or when EVERY AES-256-GCM input — `(key, nonce, AAD,
   plaintext)` — is byte-identical (which reproduces the exact same ciphertext
   and authentication tag).
2. For per-task `ANCHOR_MATERIAL` objects (`K_mat`): `anchor_commit`
   (`artifact_index = 0`) and `commitment_list` (`artifact_index = 1`) are
   immutable once committed on chain; any re-upload MUST be byte-identical
   ciphertext. On-time opening uses `artifact_index = 2` (`"anchor_opening:0"`)
   and a late resubmission uses disjoint `artifact_index = 3`
   (`"anchor_opening:1"`), so a changed late opening never collides with
   attempt 0's nonces and never forces `K_mat` rotation (preserving
   decryptability of `anchor_commit` and `commitment_list` under the single
   `K_mat` wrapped on chain in `AnchorAuditState.wrapped_material_key`).
3. For any other object where **any AEAD input changes** — either any plaintext
   byte OR any field entering the segment/frame AAD (such as a fresh merged
   epoch `proof_package` or `epoch_manifest` under a new epoch) — the producer
   MUST generate a **fresh cryptographically random 32-byte symmetric key**
   (`K_epoch'`, etc.) and commit its new `key_commitment`. Reusing a symmetric
   key at the same `(artifact_index, segment_index)` across distinct
   `(AAD, plaintext)` pairs repeats the AES-256-GCM nonce and is strictly
   forbidden.
4. **Plaintext length & traffic-analysis boundary**: V1 AES-256-GCM framing is
   deliberately unpadded so on-chain commitment size bounds and metering remain
   deterministic (`output_size_bytes - 16 * output_leaf_count` exposes the exact
   total plaintext output byte length, and any segmented ciphertext length minus
   `16 * max(1, ceil(P / 65536))` exposes exact plaintext length `P`, alongside
   public `generated_token_count` and `input_size_bytes`). Clients requiring
   input-length hiding may pad application payloads inside
   `EncryptedInputEnvelopeV1.user_input_payload`; output-length hiding is out of
   scope for `PAYLOAD_MODE_V1_ENCRYPTED` and requires a future padded
   `PayloadModeV1` scheme.

## 5. Fast-Dispatch Parallel Key Delivery and Disputes

1. **Worker capability & rotating recipient key**: A Worker opting into
   encrypted orders signs `StandingHandraiseV1` with `schema_version = 2`,
   `encryption_supported = true`, and a 65-byte uncompressed P-256
   `recipient_pubkey` rotated on `worker_recipient_key_rotation_blocks`
   (decoupled from slot-count re-signing; old private keys are retained until
   every ticket bound to them settles, voids, or expires).
2. **Parallel dispatch, input size bound, & key delivery**: On encrypted
   orders, `TaskOrderV3.input_size_bytes` MUST satisfy
   `16 <= input_size_bytes <= max_worker_evidence_bytes_v1` (and governance MUST
   NOT decrease `max_worker_evidence_bytes_v1` once `encryption_activation_height > 0`,
   so any admitted encrypted order's ciphertext always fits within delayed
   `MsgSubmitFalseInputUnavailableEvidence` filings). After `OpenTask` uploads encrypted
   input ciphertext (`TaskOrderV3.input_hash = SHA256(ciphertext)`, encrypting a
   canonical serialized `EncryptedInputEnvelopeV1`) together with
   `OpenTaskHeader.salted_generation_params_attestation`, the Builder sends
   `DispatchOfferV1` to the target Worker and simultaneously streams
   `DispatchOfferNoticeV1` (`TRUEOPEN_DISPATCH_OFFER_NOTICE_V1`) to the SDK via
   `SubscribeDispatchOffers`. Both `SubscribeDispatchOffers` and
   `DeliverInputKey` are included in the `SessionGrantV1` and registered
   session-key allowlist alongside `OpenTask`; the Builder MUST verify that the
   authenticated `signer_address` equals `SignedOrderV2.order.user_address` and
   that `DeliverInputKey.dispatch_ticket_hash` names this Builder's currently
   active pending encrypted dispatch attempt for `task_id`. The SDK verifies the
   Builder's VRF proof and signature, candidate eligibility, standing handraise
   signature and Merkle inclusion proof, and its local rank threshold before
   calling `DeliverInputKey` with a `KeyPackageV1` bound to
   `dispatch_ticket_hash` AND an order-bound P-256 Schnorr
   `InputKeyDeliveryAuthorizationV1`:
   ```text
   e = uint256_be(H_FIELDS_V1("TRUEOPEN_INPUT_KEY_DELIVERY_AUTH_V1",
     uint32_be(1), chain_id, session_id, task_id, dispatch_ticket_hash,
     key_package_hash, user_recipient_pubkey, R)) mod n
   ```
   verifying `s*G == R + e*user_recipient_pubkey` (`0 < s < n`, 97-byte
   `R(65) || s(32)`). **Single immutable authorization anchor (identical across
   ingress, admission, and delayed disputes — including unrecorded orders)**:
   `user_recipient_pubkey` MUST equal `TaskOrderV3.user_recipient_pubkey`
   (committed inside `task_hash` and frozen onto
   `TaskCoreState.accepted_user_recipient_pubkey`,
   `DispatchCompensationClaimState.order_user_recipient_pubkey`, and
   `DispatchChallengeState.challenged_user_recipient_pubkey`), completely
   independent of `SignedOrderV2` signature metadata or session-key rotation.
   `BuilderInputKeyDeliveryReceiptV1` is signed **ONLY after** receiving the
   target Worker's `DispatchAcceptV1`, when constructing and dispatching chunk 0
   of `DispatchInputResponseV1` (never while the Worker offer is still pending,
   so a pre-accept Worker rejection or offer timeout NEVER produces a signed
   delivery receipt). Its field 11 (`delivered_attestation_digest`) commits the
   exact chunk-0 `SaltedGenerationParamsAttestationV1` including its
   `user_signature`:
   ```text
   delivered_attestation_digest = H_FIELDS_V1(
     "TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1",
     uint32_be(schema_version), chain_id, task_id, order_digest,
     input_key_commitment, salted_generation_params_digest,
     signature_scheme, user_signature, uint64_be(signature_chain_id))
   ```
   When `DeliverInputKey` returns `accepted = true`,
   `DeliverInputKeyResponse.delivery_receipt` (field 4) is populated if and
   only if the Worker has already sent `DispatchAcceptV1` AND chunk 0 has been
   dispatched; if either the Worker offer or chunk-0 dispatch is still pending,
   `delivery_receipt` MUST be absent on `DeliverInputKeyResponse`, and once
   `DispatchAcceptV1` arrives and chunk 0 is dispatched the Builder emits the
   signed receipt on `GetTaskEvents(DISPATCH_ACCEPTED)` and on any
   `GetTaskEvents(INPUT_UNAVAILABLE)` (`TaskEventDetailV1` field 10), so the
   owner retains the signed receipt for any later
   `MsgSubmitFalseInputUnavailableEvidence` and no party can substitute a valid
   signature for an invalid chunk-0 attestation.
3. **Delivery & two exits**: The Builder verifies the key package's PoP,
   context, and `key_delivery_auth` before forwarding it on chunk 0 of
   `DispatchInputResponseV1` along with `key_package_hash` (REQUIRED on EVERY
   chunk `chunk_index >= 0` of an encrypted order and included in
   `builder_service_signature`), the compact `BuilderInputKeyDeliveryReceiptV1`
   (whose `delivered_attestation_digest` MUST equal
   `TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1(attestation)`), and the
   user-signed post-encryption `SaltedGenerationParamsAttestationV1` (consumers
   require all three attachments on encrypted chunk 0, recompute
   `TRUEOPEN_KEY_PACKAGE_V1` and `TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1`,
   verify the receipt's scope and Builder signature, and before executing
   inference the Worker MUST verify `attestation.order_digest == ticket.task_hash`,
   `TRUEOPEN_SALTED_GENERATION_PARAMS_V1` matches the decrypted
   `EncryptedInputEnvelopeV1`, and the redacted parameter projection matches
   `TaskOrderV3.generation_params`). From that point, there are strictly two
   exits within `input_key_delivery_timeout_ms`:
   - **Exit 1 (Verified `InputUnavailableClaimV1`)**: the Worker signs a valid
     `InputUnavailableClaimV1` (including `ENVELOPE_PARAMS_MISMATCH = 5` with
     `delivered_attestation_digest` field 13 if the decrypted envelope fails
     decode, attestation signature/digest, or redacted-projection verification),
     voiding the attempt. For Reasons 1 and 3 (`BAD_KEY_PACKAGE_SIGNATURE` and
     `KEY_COMMITMENT_MISMATCH`), the Builder may fail over to the next rank on
     the same `order_digest`. For Reasons 4 and 5 (`CIPHERTEXT_AUTH_FAILED` and
     `ENVELOPE_PARAMS_MISMATCH`), because the encrypted input and envelope are
     identical across ranks and the live Builder holds neither `K_in` nor an
     on-chain upheld falsity verdict, the live Builder MUST NOT fail over
     directly to a later rank on the same `order_digest` unless an UPHELD
     `FALSE_INPUT_UNAVAILABLE` complaint already exists on chain for
     `(task_id, dispatch_ticket_hash)`; instead it terminates live dispatch for
     that `order_digest` and emits `GetTaskEvents(INPUT_UNAVAILABLE)` so the
     owner can either file `MsgSubmitFalseInputUnavailableEvidence` or re-sign
     a fresh `SignedOrderV2` with a new `K_in'`.
   - **Exit 2 (Record the dispatch)**: the Worker returns `InputReadyAckV1`
     (committing `salted_generation_params_digest` field 9) so the Builder can
     sign `DispatchRecordV1` and submit `MsgRecordDispatch` immediately in
     parallel with prefill (fast path: `winner_input_ready_acks`); OR if the
     Worker remains silent past `input_key_delivery_timeout_ms` without sending
     either `InputReadyAckV1` or a verified `InputUnavailableClaimV1`, the
     Builder signs `DispatchRecordV1` and submits `MsgRecordDispatch` via the
     guarded silent-record path (`winner_silent_key_deliveries`), publishing
     the SDK-authorized HPKE `KeyPackageV1` (never `K_in`) and full
     `SaltedGenerationParamsAttestationV1` in `WinnerSilentKeyDeliveryState`.
     This simultaneously prevents a silent Worker from blocking recording,
     evading inference timeout, or claiming dispatch compensation, AND prevents
     a malicious Builder from forcibly recording an honest Worker without SDK
     key delivery or with a withheld chunk 0 (the honest Worker recovers
     `key_package` and `attestation` directly from chain state via
     `QueryWinnerSilentKeyDelivery`, or proves Builder attestation equivocation
     or silent-recorded Reason 3/4/5 defects via
     `MsgSubmitWinnerInputDeliveryFault`).
   Once a Builder has issued `BuilderInputKeyDeliveryReceiptV1` on chunk 0, it
   MUST NOT issue a second `BuilderInputKeyDeliveryReceiptV1` to a later rank
   unless it holds a verifiable `InputUnavailableClaimV1` defended via
   `InputUnavailableRebuttalV1` (or the prior attempt was voided by a record
   rejection or binding change).
   To prevent live refusals or Builder sync from disclosing `K_in` to Builders,
   `InputUnavailableClaimV1.shared_secret_proof` is required ONLY for
   `KEY_COMMITMENT_MISMATCH (3)` (where an honest disclosure opens a mismatched
   key rather than the user's real `K_in`) and is strictly FORBIDDEN for Reasons
   1, 2, 4, and 5; `delivered_attestation_digest` (field 13) is required ONLY
   for `ENVELOPE_PARAMS_MISMATCH (5)` and forbidden otherwise. For
   `CIPHERTEXT_AUTH_FAILED (4)`, let `num_segments = (order.input_size_bytes +
   65551) / 65552`; valid indices satisfy `0 <= failing_segment_index <
   num_segments` (live Builders MUST reject out-of-range Reason 4 claims).
4. **Attempts, admission enforcement, compensation, and evidence**:
   - Missing SDK key delivery within `input_key_delivery_timeout_ms` records
     `DISPATCH_ATTEMPT_OUTCOME_V1_NO_KEY_DELIVERED`; verified
     `InputUnavailableClaimV1` (`BAD_KEY_PACKAGE_SIGNATURE`,
     `KEY_COMMITMENT_MISMATCH`, `CIPHERTEXT_AUTH_FAILED` with valid
     `failing_segment_index < num_segments`, or `ENVELOPE_PARAMS_MISMATCH`)
     records `DISPATCH_ATTEMPT_OUTCOME_V1_INPUT_UNAVAILABLE` with
     `DispatchAttemptV1.reject_digest_or_zero32` set to the claim's
     `TRUEOPEN_INPUT_UNAVAILABLE_CLAIM_V1` signing digest (replicated on
     `BuilderSyncAttemptV1.input_unavailable_claim`, which rejects
     `CIPHERTEXT_HASH_MISMATCH`, rejects conflicting terminal outcomes or claim
     digests for the same ticket across standalone attempts and `record.rounds`,
     and verifies Worker signatures via `VerifyDispatchProof`; on encrypted
     orders an outstanding attempt prior to `DispatchAcceptV1` syncs with
     `outcome = UNSPECIFIED (0)` and `accept` absent, a received provisional
     `DispatchAcceptV1` prior to `InputReadyAckV1` MUST be synced with
     `outcome = UNSPECIFIED (0)` carrying `accept` (field 6), and the attempt
     transitions from `0` to `ACCEPTED (1)` once `InputReadyAckV1` is verified
     OR once `input_key_delivery_timeout_ms` elapses after chunk-0 delivery with
     no verified `InputUnavailableClaimV1`, or from `0` to `NO_KEY_DELIVERED (6)`,
     `INPUT_UNAVAILABLE (7)`, `REJECTED (2)`, or pre-accept `TIMEOUT (3)` — once
     any nonzero outcome is synced for a ticket, it is immutable). For **ALL FIVE**
     `InputUnavailableReasonV1` values — explicitly including
     `CIPHERTEXT_HASH_MISMATCH (2)` even though Reason 2 never enters
     `DispatchRecordV1`, `BuilderSyncAttemptV1`, `MsgRecordDispatch`, or
     `InputUnavailableRebuttalV1` — the Builder emits
     `GetTaskEvents(INPUT_UNAVAILABLE)` with `TaskEventDetailV1` fields 9–13
     carrying the raw claim, delivery receipt, ticket, `handraise_root`, and
     `worker_handraise_proof` so the owner can file
     `MsgSubmitFalseInputUnavailableEvidence` even after SDK reconnection.
     At `MsgRecordDispatch` admission:
     - For every encrypted `DispatchEntryV1` (not `TakeoverEntryV1`, which
       records no Task), the Builder MUST supply **EXACTLY ONE** (XOR) of:
       (a) **Fast path (`MsgRecordDispatch.winner_input_ready_acks`)**: the
           winner Worker's signed `InputReadyAckV1` (Keeper verifies the
           Worker's service signature and requires
           `ack.salted_generation_params_digest == att.salted_generation_params_digest`);
           OR
       (b) **Silent-record path (`MsgRecordDispatch.winner_silent_key_deliveries`)**:
           used when the winner Worker remained silent past
           `input_key_delivery_timeout_ms` without sending `InputReadyAckV1` or
           a verified `InputUnavailableClaimV1`. Keeper verifies
           `delivery_receipt` (Builder signature, scope,
           `key_package_hash == TRUEOPEN_KEY_PACKAGE_V1(key_package)`, and
           `delivered_attestation_digest == TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1(att)`),
           `input_key_delivery_auth` under immutable `order.user_recipient_pubkey`
           (blocking zero-key forced recording), `handraise_root` and
           `worker_handraise_proof` (schema-2 `encryption_supported == true`),
           and `key_package` P-256 curve/scalar/PoP/context binding (blocking
           Reason 1 bad-package forced recording), and persists
           `WinnerSilentKeyDeliveryState` (exported in `GenesisState` field 117,
           queryable via `QueryWinnerSilentKeyDelivery`) so an honest Worker
           whose chunk 0 was withheld can recover `key_package` and
           `attestation` directly from chain state and execute inference.
       On BOTH paths, the Keeper freezes
       `TaskCoreState.accepted_delivered_attestation_digest`,
       `TaskCoreState.accepted_input_key_commitment`, and
       `TaskCoreState.accepted_input_size_bytes`.
     - `MsgSubmitWinnerInputDeliveryFault` lets the admitted winner Worker
       (`TaskAssignmentState.winner_worker`'s ACTIVE service address), at or
       before `TaskAssignmentState.infer_deadline_height` and before any
       `InferReceipt` is accepted (`TaskCoreState.receipt_status ==
       RECEIPT_STATUS_NONE`), prove an objective pre-receipt fault:
       - `BUILDER_ATTESTATION_EQUIVOCATION (1)` (open on **ANY** recorded
         encrypted task): Worker submits the Builder-signed chunk-0
         `BuilderInputKeyDeliveryReceiptV1` for `(task_id,
         accepted_dispatch_ticket_hash)`; UPHELD with zero secret disclosure
         iff `delivery_receipt.delivered_attestation_digest !=
         TaskCoreState.accepted_delivered_attestation_digest` (or, when
         `WinnerSilentKeyDeliveryState` exists,
         `delivery_receipt.key_package_hash !=
         WinnerSilentKeyDeliveryState.key_package_hash`), voiding the task
         without Worker fault and slashing the equivocating Builder.
       - `KEY_COMMITMENT_MISMATCH (2)`, `CIPHERTEXT_AUTH_FAILED (3)`, and
         `ENVELOPE_PARAMS_MISMATCH (4)` (open **ONLY** on silent-recorded tasks
         where `WinnerSilentKeyDeliveryState` exists): deterministic on-chain
         verification via DLEQ (`KEY_COMMITMENT_MISMATCH`) or committed
         `input_ciphertext` + `input_key` (`CIPHERTEXT_AUTH_FAILED` /
         `ENVELOPE_PARAMS_MISMATCH`, reusing `WinnerSilentKeyDeliveryState.attestation`).
         Upheld voids the task without Worker fault; any false Worker filing
         (where the key, ciphertext, or envelope actually verifies cleanly) is
         REJECTED with objective Worker fraud slashing
         (`objective_forgery_slash_bps_snapshot`).
     - For every `INPUT_UNAVAILABLE` attempt in `record.rounds`, the Builder
       MUST supply a matching `InputUnavailableAdmissionProofV1` in
       `MsgRecordDispatch.input_unavailable_proofs`:
       - `BAD_KEY_PACKAGE_SIGNATURE (1)` and `KEY_COMMITMENT_MISMATCH (3)`:
         Keeper verifies `input_key_delivery_auth` against
         `order.user_recipient_pubkey`, verifies `worker_handraise` inclusion in
         the round's `handraise_root_digest`, and **deterministically proves the
         package defect on chain** (invalid PoP/context for reason 1; HPKE
         decrypt failure or key-commitment mismatch via DLEQ for reason 3)
         before counting a user-attributable skip (bounded by
         `max_input_unavailable_per_order` and `max_skips`). A false Worker
         refusal can NEVER consume a user skip.
       - `CIPHERTEXT_AUTH_FAILED (4)` and `ENVELOPE_PARAMS_MISMATCH (5)`:
         because the ciphertext and envelope are identical across ranks of the
         same `order_digest`, an honest defect terminates dispatch; on
         `MsgRecordDispatch` (where a later rank succeeded on the exact same
         `order_digest`), reasons 4 and 5 are admissible ONLY when an UPHELD
         `FALSE_INPUT_UNAVAILABLE` complaint already exists for `(task_id,
         dispatch_ticket_hash)` with `complaint.adjudicated_claim_digest ==
         TRUEOPEN_INPUT_UNAVAILABLE_CLAIM_V1(unavailable_claim)`, attributing
         the skip to Worker fault without consuming
         `max_input_unavailable_per_order`.
       - `CIPHERTEXT_HASH_MISMATCH (2)` is strictly a Builder-delivery refusal
         and never enters `DispatchRecordV1`, `BuilderSyncAttemptV1`,
         `MsgRecordDispatch`, or `InputUnavailableRebuttalV1`.
   - Consumers receiving `DispatchInputResponseV1` MUST enforce
     `SignedOrderV2.order.payload_mode` (setting
     `ProofKeyOptions.RequireEncryptedInput = true` on encrypted orders so
     `key_package_hash` is verified on EVERY chunk `chunk_index >= 0` and
     `key_package`, `delivery_receipt`, and `salted_generation_params_attestation`
     are verified on chunk 0, and requiring all four absent on plaintext orders).
   - `MsgClaimDispatchCompensation` on encrypted orders requires
     `input_delivery_receipt` and freezes `input_key_package_hash`,
     `order_input_hash`, `order_input_size_bytes`, `order_input_key_commitment`,
     `ticket_handraise_root_digest`, `order_user_address`, immutable
     `order_user_recipient_pubkey` (from `TaskOrderV3.user_recipient_pubkey`,
     committed inside `task_hash`), and `delivered_attestation_digest`
     (from `input_delivery_receipt.delivered_attestation_digest`) onto
     `DispatchCompensationClaimState` (even for unrecorded orders);
     `MsgRebutDispatchCompensation` rebuts the claimant Worker's OWN claim on
     its OWN ticket with a self-contained `InputUnavailableRebuttalV1`
     (`unavailable_claim`, `key_package`, `worker_handraise`, `handraise_root`,
     `worker_handraise_proof`, `key_delivery_auth` — NEVER `K_in` or
     `input_ciphertext`). For Reason 5, the Keeper additionally requires
     `unavailable_claim.delivered_attestation_digest ==
     claim_state.delivered_attestation_digest`; `key_delivery_auth`
     is verified against frozen `order_user_recipient_pubkey`, and
     `CIPHERTEXT_HASH_MISMATCH` is rejected.
   - `MsgChallengeDispatchDoubleDispatch` accepts two
     `BuilderInputKeyDeliveryReceiptV1` objects and their tickets for distinct
     attempts of the same order, freezing `challenged_input_key_package_hash`,
     `challenged_order_input_hash`, `challenged_order_input_size_bytes`,
     `challenged_input_key_commitment`, `challenged_handraise_root_digest`,
     `challenged_session_id`, `challenged_user_address`,
     `challenged_earliest_submit_height`, `challenged_bound_change_height`,
     `challenged_user_recipient_pubkey`, `challenged_target_operator_address`,
     and `challenged_delivered_attestation_digest` onto
     `DispatchChallengeState`; the Builder defends via
     `MsgRespondDispatchChallenge` carrying `InputUnavailableRebuttalV1`
     (including `key_delivery_auth` verified against
     `challenged_user_recipient_pubkey`, with service-key cutoff verified against
     `max(challenged_earliest_submit_height, challenged_bound_change_height)`).
     Reasons 1 and 3 are deterministically verified on chain; Reasons 4 and 5
     are admissible in `MsgRespondDispatchChallenge` ONLY when an UPHELD
     `FALSE_INPUT_UNAVAILABLE` complaint already exists for `(task_id,
     challenged_ticket_hash)` with `complaint.adjudicated_claim_digest ==
     TRUEOPEN_INPUT_UNAVAILABLE_CLAIM_V1(unavailable_claim)` (and for Reason 5,
     matching `challenged_delivered_attestation_digest`), so Builders never
     hold or disclose `K_in`.
   - `MsgSubmitFalseInputUnavailableEvidence` lets the order owner prove a
     Worker's `InputUnavailableClaimV1` was false (carrying `handraise_root` and
     `worker_handraise_proof` verified against `ticket.handraise_root_digest` so
     `worker_handraise` is authenticated; the owner obtains all required raw
     objects from `DeliverInputKeyResponse.delivery_receipt` and
     `GetTaskEvents(INPUT_UNAVAILABLE)` `TaskEventDetailV1` fields 9–13). For
     **ALL FIVE** reasons before per-reason adjudication, the Keeper verifies
     `signed_order`, `ticket`, `handraise_root`, `worker_handraise_proof`,
     `delivery_receipt`, and `unavailable_claim` signatures and scope agreement,
     and enforces exact package binding
     `TRUEOPEN_KEY_PACKAGE_V1(key_package) == delivery_receipt.key_package_hash ==
     unavailable_claim.key_package_hash` (so a valid substitute package can
     never stand in for a legitimately refused package). On adjudication, it
     records a post-accept refusal fault and persists
     `KeyComplaintState.adjudicated_claim_digest =
     TRUEOPEN_INPUT_UNAVAILABLE_CLAIM_V1(unavailable_claim)`:
     `BAD_KEY_PACKAGE_SIGNATURE` (valid package), `CIPHERTEXT_HASH_MISMATCH`
     (`observed_ciphertext_hash == order.input_hash`), `KEY_COMMITMENT_MISMATCH`
     (DLEQ opens to `input_key_commitment`), `CIPHERTEXT_AUTH_FAILED`
     (if `failing_segment_index >= (order.input_size_bytes + 65551) / 65552`,
     `input_ciphertext` MUST be empty and `input_key` MUST be absent, and the
     complaint is immediately UPHELD without disclosing `K_in`; otherwise the
     owner submits bounded `input_ciphertext` verified against `order.input_hash`
     and `input_size_bytes` AND its 32-byte `input_key` verified against
     `order.input_key_commitment`, from which the chain slices
     `failing_segment_index` and computes `is_final`), or
     `ENVELOPE_PARAMS_MISMATCH` (owner submits bounded `input_ciphertext`,
     32-byte `input_key` verified against `order.input_key_commitment`, and
     `attestation` requiring `TRUEOPEN_DELIVERED_SALTED_PARAMS_ATTESTATION_V1(attestation) ==
     delivery_receipt.delivered_attestation_digest ==
     unavailable_claim.delivered_attestation_digest`; chain decrypts all
     segments into `EncryptedInputEnvelopeV1`, verifies `attestation` EIP-712
     signature and `order_digest == TRUEOPEN_TASK_ORDER_V3(signed_order.order)`,
     verifies `TRUEOPEN_SALTED_GENERATION_PARAMS_V1(chain_id, task_id,
     envelope.canonical_full_generation_params_json,
     envelope.generation_params_salt) == attestation.salted_generation_params_digest`,
     and verifies redacted projection equality against
     `signed_order.order.generation_params`).
     Open from `order.earliest_submit_height` until
     `order.order_expire_height + dispatch_claim_window_blocks + dispatch_rebuttal_window_blocks`.
   - **Worker-committed encrypted receipts, output stream header binding, and
     equivocation complaints**: When uploading an encrypted output stream
     (`OutputStreamHeaderV2`), the Worker's
     `request_auth.service_authorization_nonce` fixes the authoritative
     `OutputStreamHeaderProofV1.service_authorization_nonce`. On
     `PAYLOAD_MODE_V1_ENCRYPTED`, the Worker signs `InferReceiptV3` under
     dedicated domain `TRUEOPEN_INFER_RECEIPT_ENCRYPTED_V1` (all 18 fields of
     `TRUEOPEN_INFER_RECEIPT_V3` including `dispatch_ticket_hash`, PLUS
     `output_stream_header_digest` and
     `uint64_be(output_stream_header_service_authorization_nonce)`), committing
     the exact accepted stream header and upload key generation so no relayer
     can substitute an alternate header. At `MsgSubmitInferReceipt` (and on
     `nexus.v1.SubmitInferReceiptRequest` field 2 when relaying through a Task
     Builder that may not yet hold the replicated output stream), the
     submitter MUST attach `MsgSubmitInferReceipt.output_stream_header`; the
     Keeper verifies `TRUEOPEN_OUTPUT_STREAM_HEADER_V1(header) == receipt.output_stream_header_digest`,
     `header.service_authorization_nonce == receipt.output_stream_header_service_authorization_nonce`,
     `DispatchRecordState.winner_service_authorization_nonce <= header.service_authorization_nonce <= receipt.service_authorization_nonce`,
     `header.task_hash == TaskCoreState.accepted_task_hash`,
     `header.dispatch_ticket_hash == TaskAssignmentState.dispatch_ticket_hash`,
     `header.stream_instance == 1`,
     `header.user_recipient_pubkey == TaskCoreState.accepted_user_recipient_pubkey`,
     `header.output_key_commitment == receipt.output_key_commitment`, verifies
     `header.worker_signature` against the Worker's retained `(current,
     previous)` service key binding, and freezes `output_stream_header_digest`,
     `output_key_package_hash`,
     `output_stream_header_service_authorization_nonce`, and the verified
     33-byte `output_stream_header_signer_pubkey` onto `InferReceiptState`
     (while `ServiceKeyResponsibilityState` also retains responsibility through
     `output_key_complaint_blocks`). Within `output_key_complaint_blocks` after
     receipt acceptance, `MsgSubmitOutputKeyComplaint` supports BOTH:
     (a) **Header equivocation**: if the user submits a valid Worker-signed
         `stream_header` for `(accepted_task_hash, accepted_dispatch_ticket_hash,
         stream_instance = 1)` whose `TRUEOPEN_OUTPUT_STREAM_HEADER_V1` digest
         differs from `InferReceiptState.output_stream_header_digest` (verified
         against the Worker's retained `(current, previous)` key binding),
         `key_package`, `shared_secret_proof`, and `frame_proof` MUST all be
         omitted and the complaint is immediately UPHELD as Worker fault
         without key disclosure;
     (b) **Frozen-header defect**: `stream_header` matches `InferReceiptState`'s
         frozen digest, `output_key_package_hash`, nonce, and verified signer
         pubkey, and `key_package` MUST be present and match
         `stream_header.key_package_hash`: failing PoP/context (`shared_secret_proof`
         and `frame_proof` omitted) is UPHELD; otherwise `shared_secret_proof`
         MUST verify under `accepted_user_recipient_pubkey`, where HPKE
         `OpenBaseWithDH` AEAD failure -> UPHELD, key commitment mismatch ->
         UPHELD, or matching `K_out` with valid `CiphertextFrameProofV1` failing
         AES-256-GCM authentication -> UPHELD.
   - `MsgSubmitVerifierKeyComplaint` lets a selected Verifier prove a bad key
     package in a producer's signed `VerifierKeyPackageManifestV1` (verifying
     `recipient_pubkey` directly against
     `VerifierAssignmentState.selected_verifiers[i].recipient_pubkey`), open
     from `open_verify_height` through `verify_deadline_height`. Because a
     malicious producer may sign a manifest containing an off-curve point,
     malformed `context_digest` width, or out-of-range PoP scalar, the complaint
     path authenticates the bounded manifest wire bytes and producer signature
     FIRST via `VerifierManifestComplaintSigningDigest` (strict wire framing
     without `KeyPackageV1` curve/scalar/width semantic rejection) before
     checking `KeyPackageV1` curve, width, scalar, PoP, and context validity
     (whereas live delivery continues to enforce full strict semantic checks).
     In addition to push delivery on `DispatchStreamFrameV1` (fields 21–22),
     `nexus.v1.IngressAPI` exposes two `CORTEX_SERVICE`-authenticated
     `TaskDataRequestAuthV1` RPCs so producers can deliver manifests and collect
     `BuilderKeyPackageReceiptV1` custody receipts from every locked Task
     Builder without opening a `DispatchStream` to each Builder, and selected
     Verifiers can actively pull manifests across reconnects and probe every
     locked Task Builder deterministically before filing
     `MsgReportDataUnavailable(KEY_PACKAGE_MISSING)`:
     - `SubmitVerifierKeyManifest` (`body_digest` domain
       `TRUEOPEN_TASK_DATA_SUBMIT_VERIFIER_KEY_MANIFEST_BODY_V1` over
       `(task_id, uint32_be(verify_round), uint32_be(phase),
       producer_operator_address_raw20, manifest_hash,
       manifest_signature_digest)` where `manifest_signature_digest =
       SHA256(manifest.service_signature)`);
     - `GetVerifierKeyManifest` (`body_digest` domain
       `TRUEOPEN_TASK_DATA_GET_VERIFIER_KEY_MANIFEST_BODY_V1` over
       `(task_id, uint32_be(verify_round), uint32_be(phase),
       producer_operator_address_raw20)`).
   - **Phase- and producer-scoped key-package availability, custody grace, and
     Genesis recomputation**:
     Governance invariant when encryption is active:
     `verifier_key_delivery_blocks > 0`, `key_package_custody_grace_blocks > 0`,
     `verifier_key_delivery_blocks + key_package_custody_grace_blocks <
     min(deadlines.commit_window_blocks, deadlines.reveal_window_blocks,
     deadlines.collection_window_blocks - deadlines.commit_window_blocks -
     deadlines.reveal_window_blocks)`, AND when `challenge.max_verify_round > 1`,
     ALSO `< min(challenge.commit_window_blocks, challenge.reveal_window_blocks)`.
     Each applicable phase freezes three strictly separated clocks:
     - `WORKER_COMMIT` (all verify rounds): delivery `<= open_verify_height + verifier_key_delivery_blocks`,
       reports in `(delivery, commit_deadline_height - key_package_custody_grace_blocks]`,
       custody defense `<= commit_deadline_height` (settlement at `commit_deadline_height`);
     - `WORKER_REVEAL` (all verify rounds): delivery `<= reveal_start_height + verifier_key_delivery_blocks`,
       reports in `(delivery, reveal_deadline_height - key_package_custody_grace_blocks]`,
       custody defense `<= reveal_deadline_height` (settlement at `reveal_deadline_height`);
     - `VERIFIER_REVEAL` (`verify_round == 1` only, where `verify_deadline_height > reveal_deadline_height`):
       delivery `<= reveal_deadline_height + verifier_key_delivery_blocks`,
       reports in `(delivery, verify_deadline_height - key_package_custody_grace_blocks]`,
       custody defense `<= verify_deadline_height` (settlement at `verify_deadline_height`).
       Funded challenge rounds (`verify_round >= 2`) freeze `reveal_deadline_height ==
       verify_deadline_height` and have no post-reveal phase, so `VERIFIER_REVEAL`
       `KEY_PACKAGE_MISSING` reports are excluded on `verify_round >= 2`.
     `MsgReportDataUnavailable(reason = KEY_PACKAGE_MISSING, delivery_phase, missing_producer_operator_address)`
     persists `KeyPackageUnavailableReportState` (digest
     `TRUEOPEN_KEY_PACKAGE_UNAVAILABLE_REPORT_V1`) and settles into
     `KeyPackageUnavailableAggregateState` at `custody_deadline` (NEVER before
     custody grace closes!). Quorum `ceil(2 * eligible_reporters / 3)`
     (`selected_verifier_count` for Worker phases; `selected_verifier_count - 1`
     for `VERIFIER_REVEAL`) is required for EITHER fault: below quorum, no fault
     is attributed; at or above quorum for `(builder, producer, phase)`, valid
     `KeyPackageCustodyState` recorded by `custody_deadline` routes fault to
     that Builder (round-1 data-ready attester tag 5) and exonerates the
     producer, while absence of custody across all locked Task Builders reaching
     quorum attributes fault to the missing producer. All three tables are
     retained until `task_finality_height + evidence_retention_blocks_snapshot`,
     exported in `GenesisState` (fields 113–115), and validated on Genesis
     import by recomputing every `KeyPackageUnavailableAggregateState` from
     exported `KeyPackageUnavailableReportState` and `KeyPackageCustodyState`
     primaries.

### 5.1 Deterministic Complaint IDs, Replay Fingerprints, Retention Floor, and Key-Disclosure Policy

Every on-chain key complaint resolves to a deterministic `complaint_id`:

```text
complaint_id = H_FIELDS_V1("TRUEOPEN_KEY_COMPLAINT_ID_V1",
  chain_id                 : string,
  kind                     : uint32_be(KeyComplaintKindV1),
  task_id_or_zero32        : bytes32, // ZERO32 when task_id absent (VALIDATOR_SET)
  reference_hash           : bytes32,
  complainant_address      : raw20)
```

Canonical `complainant_address` (raw20) and `reference_hash` per kind:

| `KeyComplaintKindV1` | `task_id_or_zero32` | `reference_hash` | Canonical `complainant_address` (raw20) |
|---|---|---|---|
| `AUDIT_EPOCH` (`1`) | `ZERO32` (`VALIDATOR_SET`) or `panel_lead_task_id` (`VERIFIER_PANEL`) | `key_package_manifest_hash` | Decoded `recipient_address` (valoper or Verifier) |
| `FALSE_INPUT_UNAVAILABLE` (`2`) | `task_id` | `dispatch_ticket_hash` | Decoded `signed_order.order.user_address` |
| `OUTPUT_KEY` (`3`) | `task_id` | `TRUEOPEN_OUTPUT_STREAM_HEADER_V1(stream_header)` (distinguishing frozen-header complaints from equivocation headers) | Decoded `TaskCoreState.user_address` |
| `VERIFIER_KEY` (`4`) | `task_id` | `H_FIELDS_V1("TRUEOPEN_VERIFIER_KEY_COMPLAINT_REF_V1", manifest_hash, uint32_be(entry_index), key_package_hash)` | Decoded `manifest.entries[entry_index].recipient_operator_address` |
| `WINNER_INPUT_DELIVERY_FAULT` (`5`) | `task_id` | `TaskAssignmentState.dispatch_ticket_hash` | Decoded `TaskAssignmentState.winner_worker` |

`KeyComplaintState.request_fingerprint` commits the exact canonical complaint
payload (excluding `submitter_address` and order EIP-712 signature metadata)
under `TRUEOPEN_KEY_COMPLAINT_FINGERPRINT_V1`:

- `AUDIT_EPOCH (1)`: `(uint32_be(1), key_package_manifest_hash, recipient_address_raw20, task_id_or_zero32, uint32_be(panel_round), NESTED_V1(shared_secret_proof))`
- `FALSE_INPUT_UNAVAILABLE (2)`: `(uint32_be(2), task_id, order_digest, ticket_digest, handraise_root_digest, delivery_receipt_digest, key_package_hash, unavailable_claim_digest, sha256(input_ciphertext), OPTIONAL_V1(attestation_digest), OPTIONAL_V1(input_key))`
- `OUTPUT_KEY (3)`: `(uint32_be(3), task_id, output_stream_header_digest, OPTIONAL_V1(key_package_hash), OPTIONAL_V1(shared_secret_proof), OPTIONAL_V1(frame_proof))`
- `VERIFIER_KEY (4)`: `(uint32_be(4), task_id, uint32_be(verify_round), manifest_hash, uint32_be(entry_index), key_package_hash, OPTIONAL_V1(shared_secret_proof))`
- `WINNER_INPUT_DELIVERY_FAULT (5)`: `(uint32_be(5), task_id, uint32_be(fault_kind), OPTIONAL_V1(delivery_receipt_digest), OPTIONAL_V1(shared_secret_proof), sha256(input_ciphertext), OPTIONAL_V1(input_key), uint64_be(failing_segment_index))`

Exact replay with matching `request_fingerprint` returns `MUTATION_STATUS_V1_NOOP`
with the stored `KeyComplaintState`; a conflicting submission with a differing
`request_fingerprint` for an already-resolved `complaint_id` is rejected.

**Frozen filing windows and retention floor**: Every `KeyComplaintState`
(`complaint_id`, `request_fingerprint`, and exported `prune_height`) is
retained until `prune_height = max(last_legal_filing_height + 1,
resolved_height + retention_blocks)` (frozen onto `KeyComplaintState.prune_height`
at resolution and exported in Genesis so unrecorded-order complaints retain
their exact floor across Genesis export/import), so a resolved complaint NEVER
expires while another submission for that `complaint_id` is still legally
eligible:

- `AUDIT_EPOCH`: `last_legal_filing_height = max_{m in frozen epoch}(m.verdict_deadline_height)` (validator mode, immutable from atomic `MsgSubmitAnchorProof` creation because post-creation attachments are forbidden) or `round.vote_deadline_height` (panel mode); `retention_blocks = AnchorKeyPackageManifestState.retention_blocks_snapshot`.
- `FALSE_INPUT_UNAVAILABLE`: `last_legal_filing_height = order.order_expire_height + dispatch_claim_window_blocks + dispatch_rebuttal_window_blocks`; `retention_blocks = TaskCoreState.evidence_retention_blocks_snapshot` if recorded, else `TaskParamsV1.evidence.max_evidence_retention_blocks` frozen at `resolved_height`.
- `OUTPUT_KEY`: `last_legal_filing_height = receipt_height + output_key_complaint_blocks`; `retention_blocks = TaskCoreState.evidence_retention_blocks_snapshot`.
- `VERIFIER_KEY`: `last_legal_filing_height = VerifierAssignmentState.verify_deadline_height`; `retention_blocks = TaskCoreState.evidence_retention_blocks_snapshot`.
- `WINNER_INPUT_DELIVERY_FAULT`: `last_legal_filing_height = TaskAssignmentState.infer_deadline_height`; `retention_blocks = TaskCoreState.evidence_retention_blocks_snapshot`.

**Public key-disclosure policy**: submitting `SharedSecretProofV1` on chain
reveals `dh_point = skR * enc` for that single key package (never `skR`), and
submitting `input_key` in `MsgSubmitFalseInputUnavailableEvidence` or a
silent-recorded `MsgSubmitWinnerInputDeliveryFault` (`CIPHERTEXT_AUTH_FAILED` /
`ENVELOPE_PARAMS_MISMATCH`) reveals `K_in` for that single task (whereas
`BUILDER_ATTESTATION_EQUIVOCATION` discloses zero secrets). When that package
actually sealed a valid symmetric key — specifically, a valid-key/bad-frame
`MsgSubmitOutputKeyComplaint` (`K_out`), a rejected `MsgSubmitAuditKeyComplaint`
(`K_epoch` and its on-chain wrapped member `K_mat`s), a `CIPHERTEXT_AUTH_FAILED`
or `ENVELOPE_PARAMS_MISMATCH` `MsgSubmitFalseInputUnavailableEvidence` (`K_in`,
disclosed ONLY when voluntarily filed by the order owner, never by Builders on
live refusals or rebuttals), a silent-recorded `MsgSubmitWinnerInputDeliveryFault`
(`K_in`, where any false Worker filing incurs objective fraud slashing
`objective_forgery_slash_bps_snapshot`), or a rejected
`MsgSubmitVerifierKeyComplaint` (that evidence key) — any chain observer can
recover that single object's symmetric key and decrypt that single disputed
object. Independent per-object keys isolate every other object and task.
Complainants MUST verify locally before submitting on chain; a user who
prioritizes confidentiality of intact earlier output frames over disputing a
later corrupted frame may omit filing a bad-frame complaint.

## 6. Anchor Audit Encryption

### 6.1 Objects Encrypted and Proof Package Coverage

For encrypted orders selected for anchor audit, all DA artifacts are stored as
ciphertext only: `anchor_commit`, `opening`, two-step `commitment_list`,
registered request input copy (under per-task `K_mat`), `AnchorEpochManifestV1`
(`epoch_manifest`, carrying `proof_plaintext_hash`, `proof_plaintext_size_bytes`,
and strictly ascending `member_task_ids` — never wrapped `K_mat`s), and
`proof_package` (under per-epoch `K_epoch`). Each member task's 48-byte
`K_epoch`-wrapped `K_mat` is stored directly on chain in
`AnchorAuditState.wrapped_material_key` (`artifact_index = 2`,
`TRUEOPEN_ANCHOR_MATERIAL_KEY_WRAP_AAD_V1`), making it cryptographically
impossible for an unjoined task's `K_mat` to be wrapped or disclosed upon
`K_epoch` release. All on-chain DA hashes and sizes (`opening_hash`,
`opening_size_bytes`, `proof_hash`, `proof_size_bytes`, `epoch_manifest_hash`,
`commitment_list_size_bytes`) commit the exact **encrypted ciphertext** stored
in DA, except `commitment_list_hash` which is `TRUEOPEN_SALTED_ANCHOR_KV_LIST_V1`.
Because proof packages carry unblinded commitments, intermediate statistics,
and optional activation rows, `proof_package` is always encrypted under `K_epoch`.

### 6.2 Deterministic Ephemeral Key Derivation for Epoch Manifests

To prevent a Worker from sealing valid epoch keys to a subset of auditors and
corrupt keys to the rest, every `KeyPackageV1` in an
`AnchorKeyPackageManifestV1` derives its ephemeral HPKE key pair deterministically
from `epoch_key`:

```text
ephemeral_ikm_i = H_FIELDS_V1("TRUEOPEN_ANCHOR_EPOCH_EPHEMERAL_IKM_V1",
  chain_id                 : string,
  worker_operator_address  : raw20,
  epoch_manifest_hash      : bytes32,
  recipient_scope_kind     : uint32_be(AnchorRecipientScopeKindV1),
  recipient_set_height     : uint64_be,
  panel_round              : uint32_be,
  recipient_address        : raw20,
  recipient_pubkey         : bytes65,
  epoch_key                : bytes32)

(skE_i, pkE_i) = DHKEM_P256.DeriveKeyPair(ephemeral_ikm_i)
```

Any auditor that successfully decrypts `epoch_key` deterministically recomputes
`(enc_i, ciphertext_i)` for every other entry in the on-chain manifest and
verifies each member's unwrapped `K_mat` against
`AnchorAuditState.material_key_commitment`.

### 6.3 Consensus-Validator Mode (`audit_mode` 0 or 1)

1. **Validator recipient key registration, block-boundary activation, and history**:
   Each consensus validator registers and rotates a 65-byte P-256
   `recipient_pubkey` via `MsgRegisterAuditRecipientKey` within
   `audit_recipient_key_max_age_blocks`. The transaction requires a 97-byte
   key-prefixed P-256 Schnorr PoP (`R || s`) under `recipient_pubkey` over:
   ```text
   H_FIELDS_V1("TRUEOPEN_AUDIT_RECIPIENT_KEY_POP_V1",
     chain_id, validator_operator_address_raw20, uint64_be(key_version),
     recipient_pubkey, R)
   ```
   A registration accepted at block `H` writes `registered_height = H`,
   `effective_height = H + 1` (block-boundary activation, eliminating intra-block
   ambiguity), and `expiry_height = (H + 1) + audit_recipient_key_max_age_blocks`.
   If multiple registrations succeed in the same block, `key_version` strictly
   increases. At any snapshot height `S`, a validator's unique active key is the
   row with the **highest `key_version`** satisfying
   `effective_height <= S < expiry_height` (superseding any earlier overlapping
   version). Historical `AuditRecipientKeyState` versions are retained per
   `(validator_operator_address, key_version)` until
   `expiry_height + anchor_verdict_window_blocks + anchor_late_window_blocks + max_evidence_retention_blocks`
   and never pruned while referenced by any open `AnchorKeyPackageManifestState`,
   even after the network switches to Verifier-panel mode (at which point new
   registrations are disabled).
2. **Readiness gate, manifest representability, proof submission, and no-coverage neutral closure**:
   - **Readiness gate**: Encrypted order admission in `audit_mode in {0, 1}`
     requires that at the current block height, bonded validators holding an
     active `AuditRecipientKeyState` represent strictly more than `2/3` of total
     bonded voting power AND the canonical `AnchorKeyPackageManifestV1` covering
     all such active-key validators fits within `max_anchor_key_manifest_bytes`.
   - **Atomic multi-task epoch proof submission & unique `epoch_key_commitment`**:
     `MsgSubmitAnchorOpening` records immutable `material_key_commitment`
     (reused across late attempt 1 under disjoint `artifact_index = 3`). On
     encrypted tasks, ALL member tasks sharing an `epoch_manifest_hash` MUST be
     submitted **atomically in ONE `MsgSubmitAnchorProof` transaction** (with
     `task_id` as the lowest raw 32-byte `task_id` and
     `additional_epoch_members` strictly ascending by raw 32-byte `task_id`;
     total members `<= max_anchor_epoch_members`). If ANY member fails
     validation, the entire transaction reverts (zero partial joins). Once
     accepted, epoch membership is immediately frozen per
     `worker_operator_address` (no post-creation attachment may reference
     `(worker_operator_address, epoch_manifest_hash)`, so
     `last_legal_filing_height` and `retention_blocks_snapshot` are immutable
     from creation), and `(worker_operator_address, epoch_key_commitment)` is
     uniquely bound 1-to-1 to `(worker_operator_address, epoch_manifest_hash)`
     in `AnchorEpochKeyLockState` (exported in Genesis field 116 and mirrored on
     `AnchorPanelRoundState.epoch_key_commitment` field 22 so the uniqueness
     lock survives Genesis export/import even if a panel round times out before
     key-package delivery and a late proof is accepted for a fresh epoch;
     scoping per `worker_operator_address` prevents another Worker from
     preempting a Worker's reservation by copying public mempool commitments,
     while reusing an already-recorded `(worker_operator_address,
     epoch_key_commitment)` with a different `epoch_manifest_hash` is strictly
     refused).
     `recipient_set_height` MUST satisfy
     `max_{m in epoch}(m.sample_height) <= recipient_set_height <= tx_height`.
     The atomic proof transaction carries the full `key_package_manifest`
     (bounded by `max_anchor_key_manifest_bytes`, `recipient_scope_kind = VALIDATOR_SET`).
     The chain verifies coverage of every bonded consensus validator at
     `recipient_set_height` holding an active (`effective_height <= recipient_set_height < expiry_height`,
     highest `key_version`) `AuditRecipientKeyState`, requiring
     `recipient_set_covered_power * 3 > recipient_set_total_bonded_power * 2`,
     strict ascending order by decoded 20-byte `recipient_address`, pairwise
     distinct `enc`, valid Schnorr PoP, and recomputed
     `TRUEOPEN_ANCHOR_EPOCH_KEY_CONTEXT_V1`.
   - **No-coverage / non-representable neutral closure**: If validator churn or
     manifest size causes NO height `h` in `[sample_height, proof_deadline_height]`
     to satisfy both `covered_power * 3 > total_bonded_power * 2` and manifest
     size `<= max_anchor_key_manifest_bytes`, the audit closes neutrally at
     `proof_deadline_height` as `ANCHOR_VERDICT_V1_NO_VERDICT` with **no Worker
     fault and no timeout slash** (`timeout_reason = UNSPECIFIED`).
3. **Single authoritative voting-power snapshot, complaints, and finality cutoff**:
   To prevent coverage-vs-quorum divergence under live validator churn,
   `AnchorKeyPackageManifestState` freezes `recipient_set_total_bonded_power`,
   `recipient_set_covered_power`, and `recipient_powers` (including exact
   selected `key_version` per covered validator) at `manifest.recipient_set_height`.
   Encrypted validator-mode votes (`MsgSubmitAnchorValidatorVote`) are accepted
   ONLY from validators in `manifest.entries`, weighted strictly by their frozen
   `recipient_powers` against `recipient_set_total_bonded_power` (and
   `AnchorVoteTallyV1.total_power` on encrypted tasks equals
   `recipient_set_total_bonded_power`):
   - `PASS` or `REJECT` finalizes immediately at `>= 2/3` frozen power;
   - At `verdict_deadline_height`, if neither `PASS` nor `REJECT` finalized:
     if `PASS > 1/3` frozen power -> `ANCHOR_VERDICT_V1_NO_VERDICT`; else if
     `REJECT + UNAVAILABLE >= 2/3` frozen power -> final `REJECT` with source
     `ANCHOR_RESULT_SOURCE_V1_MATERIAL_UNAVAILABLE` (Worker timeout fault);
     otherwise -> neutral `ANCHOR_VERDICT_V1_NO_VERDICT` with no Worker fault.
   A covered validator whose package fails to open to `epoch_key_commitment`
   files `MsgSubmitAuditKeyComplaint` signed by the validator operator's account
   or its registered `AnchorVoteKeyState.vote_address`, accepted ONLY while at
   least one audit bound to `key_package_manifest_hash` is still open
   (`final_height == 0`, `result_source == UNSPECIFIED`, and
   `current_height <= verdict_deadline_height`). The chain verifies the DLEQ
   proof against the exact frozen `(validator_operator_address, key_version)` in
   `AnchorKeyPackageManifestState.recipient_powers`; an upheld complaint
   immediately marks `AnchorKeyPackageManifestState.invalidated = true`
   (blocking all future attachment/reuse) and finalizes every still-open
   referencing task (at most `max_anchor_epoch_members`) as `REJECT` with source
   `ANCHOR_RESULT_SOURCE_V1_AUDIT_KEY_COMPLAINT` (already-finalized tasks are
   never mutated). A validator that opens `epoch_key` and detects a peer-entry
   mismatch or `K_mat` commitment mismatch votes `REJECT`.

### 6.4 Verifier-Panel Mode (`audit_mode` 2): One Panel per Epoch and Two-Step Key Delivery

1. **Atomic epoch membership lock, canonical lead election, and per-task quorum**:
   - On encrypted tasks in panel mode, ALL member tasks sharing an
     `epoch_manifest_hash` MUST be submitted **atomically in ONE
     `MsgSubmitAnchorProof` transaction** (`task_id` as the canonical lowest raw
     32-byte `panel_lead_task_id` with its 48-byte `wrapped_material_key`, plus
     `additional_epoch_members` strictly ascending by raw 32-byte `task_id` each
     with its own 48-byte `wrapped_material_key`, total members
     `<= max_anchor_epoch_members`, all sharing `winner_worker`, `audit_mode == 2`,
     identical `(model_id, profile_version)` so the drawn Verifier panel is
     eligible for every member task, and compatible frozen panel configuration
     `(anchor_panel_size, anchor_panel_threshold,
     anchor_panel_vote_window_blocks, verifier_key_delivery_blocks)`). If any
     member fails validation, the entire transaction reverts — and because
     `wrapped_material_key` is stored per frozen member on chain (never inside
     `AnchorEpochManifestV1`), an unjoined task's `K_mat` can NEVER be exposed
     when `K_epoch` is later released to the panel. Once accepted, membership is
     immediately frozen on chain per `worker_operator_address`: any subsequent
     `MsgSubmitAnchorProof` by that Worker referencing the same
     `epoch_manifest_hash` (other than an exact full-set NOOP replay) OR reusing
     `(worker_operator_address, epoch_key_commitment)` with a different
     `epoch_manifest_hash` is strictly rejected (while per-Worker scoping
     prevents cross-Worker mempool preemption). To prove a task outside a
     frozen epoch, the Worker MUST build a fresh epoch with a fresh random
     `K_epoch'`, a fresh `AnchorEpochManifestV1`, and a fresh `proof_package'`.
   - For any actual draw size `k = len(round.members)` (including non-default
     `anchor_panel_size` and underfilled draws `2 <= k < anchor_panel_size`;
     `k < 2` closes `NO_VERDICT` without drawing), the effective quorum is
     `Q(k) = ceil(2 * k / 3)` and the minimum-stake-backed `REJECT` threshold
     is `Q_stake(k) = Q(k)`. At panel draw, `member_min_stake_met[i]` checks
     whether member `i`'s effective active bond reaches
     `max_{m in epoch}(m.min_stake_snapshot)` so a single boolean per voter is
     exact across every member task in the epoch.
   - At `assignment_height`, the chain freezes `AnchorPanelRoundState.member_task_ids`
     (sorted strictly ascending by raw 32-byte `task_id`) and computes and freezes:
     ```text
     epoch_audit_scope_hash = H_FIELDS_V1("TRUEOPEN_ANCHOR_EPOCH_AUDIT_SCOPE_V1",
       chain_id, epoch_manifest_hash, worker_proof_hash,
       REPEATED_V1(NESTED_V1(task_id, opening_hash, material_key_commitment)
         for task_id in frozen member_task_ids ascending))
     ```
     Each candidate Verifier supplies its per-assignment 65-byte P-256
     `recipient_pubkey` in `VerifierHandraiseV1.recipient_pubkey`, persisted in
     `TaskCandidateFactState.recipient_pubkey` (field 20, preserved across
     pre-selection state and Genesis while excluded from V1 legal-set hash
     preimages) and frozen into `AnchorPanelRoundState.member_recipient_pubkeys`
     at post-beacon panel draw (and `SelectedVerifierV1.recipient_pubkey` for
     task verification draws).
   - **Per-task quorum, mixed-verdict attribution, and epoch-wide failures**:
     Panel members reveal `ProofVerdictResultV1` on `panel_lead_task_id` with
     `opening_hash = epoch_audit_scope_hash`, `proof_hash = worker_proof_hash`,
     legacy `verdicts` empty, and `task_verdicts` populated with one
     `AnchorTaskPositionVerdictsV1` per member task in exact `member_task_ids`
     ascending order (empty for `UNAVAILABLE`; `PASS` iff every position of
     every member task is `PASS`; `REJECT` iff at least one position of at least
     one member task is `REJECT`). `ResultReceiptV3.verifier_value_root` binds
     the epoch vote under `TRUEOPEN_EPOCH_PROOF_VERDICT_RESULT_V1`:
     ```text
     H_FIELDS_V1("TRUEOPEN_EPOCH_PROOF_VERDICT_RESULT_V1",
       chain_id, panel_lead_task_id, uint32_be(verify_round),
       verifier_operator_address_raw20, epoch_audit_scope_hash,
       worker_proof_hash, uint32_be(verdict),
       REPEATED_V1(NESTED_V1(task_id, position_verdicts)))
     ```
     Round settlement across frozen `member_task_ids` (bounded by
     `max_anchor_epoch_members`):
     - **Epoch-wide failures** (missed `key_delivery_deadline_height`, upheld
       `MsgSubmitAuditKeyComplaint`, or `>= Q(k)` `UNAVAILABLE` votes) apply
       atomically to every member task.
     - **Epoch-wide `PASS`**: `>= Q(k)` `PASS` votes assign provisional `PASS`
       to every member task.
     - **Per-task `REJECT`, `PASS`, and `NO_VERDICT` attribution**: when
       `>= Q(k)` members reveal `REJECT` (with `>= Q_stake(k)`
       minimum-stake-backed), each member task `m` is settled independently:
       - If `>= Q(k)` votes marked at least one position of `m` as `REJECT`
         (with `>= Q_stake(k)` minimum-stake-backed): `m` receives provisional
         `REJECT` (settlement-period batch forfeiture for any finalized `REJECT`
         task proceeds through existing `WorkerBatchState` rules without falsely
         tagging innocent tasks in other settlement periods).
       - Else if `>= Q(k)` votes marked all positions of `m` as `PASS`: `m`
         receives provisional `PASS`.
       - Else (`m` reached neither per-task `REJECT` quorum nor per-task `PASS`
         quorum): `m` closes neutrally as `ANCHOR_VERDICT_V1_NO_VERDICT` (no
         Worker fault for `m`).
       If NO member task individually reaches per-task `REJECT` quorum, the
       entire round closes `NO_VERDICT` (`AnchorPanelRoundState.result =
       EventAnchorPanelRoundClosed.result = ANCHOR_VERDICT_V1_NO_VERDICT`, never
       misattributing a fault without consensus on a failing task). Challenges
       (`MsgOpenChallengeRound`) target `panel_lead_task_id` whenever ANY member
       task in frozen `round.member_task_ids` holds a provisional verdict (`PASS`
       or `REJECT`), even if `panel_lead_task_id` itself closed `NO_VERDICT`;
       any member that already closed `NO_VERDICT` in the initial round remains
       finalized `NO_VERDICT` (never reopened), while each remaining member
       applies the challenge precedence rules below based on its own provisional
       verdict.
2. **Two-step post-draw key delivery, non-racing voting clock, and outer deadline budget**:
   - **Step 1 (`MsgSubmitAnchorProof`)**: Records encrypted proof pointers,
     `epoch_manifest_hash`, and `epoch_key_commitment`. `recipient_set_height`
     MUST be zero and `key_package_manifest_hash` / `key_package_manifest` MUST
     be absent because panel members are not drawn until after proof submission.
   - **Step 2 (`MsgSubmitAnchorEpochKeyPackages`)**: Whenever a panel is drawn
     (initial round, late round, or challenge round), the chain sets:
     ```text
     key_delivery_deadline_height = assignment_height + verifier_key_delivery_blocks
     vote_deadline_height         = key_delivery_deadline_height + anchor_panel_vote_window_blocks
     ```
     so key delivery never races panel voting and Verifiers always receive the
     full `anchor_panel_vote_window_blocks` after `key_delivery_deadline_height`.
     For BOTH one-step (`sampling_mode == 0`) AND two-step (`sampling_mode == 1`)
     encrypted panel audits, the frozen outer `verdict_deadline_height` adds
     `verifier_key_delivery_blocks` to every panel round span (initial, late,
     and challenge; see `docs/ANCHOR_TWO_STEP_SAMPLING_V1.md` section 6) so key
     delivery never truncates voting.
     The Worker submits `AnchorKeyPackageManifestV1` (bounded by
     `max_anchor_key_manifest_bytes`, `recipient_scope_kind = VERIFIER_PANEL`,
     `recipient_set_height = assignment_height`, `panel_round = round`) covering
     every drawn member's frozen `member_recipient_pubkeys`.
3. **Unified panel key-delivery fault attribution and challenge precedence**:
   - Let `Q = ceil(2 * len(round.members) / 3)` be the round's quorum derived
     from its drawn panel size (which equals
     `VerificationParamsV1.anchor_panel_threshold` on full draws and scales to
     `ceil(2 * k / 3)` on underfilled draws `2 <= k < anchor_panel_size`).
   - **Initial and late rounds**:
     - Missing/overdue manifest at `key_delivery_deadline_height` OR upheld
       `MsgSubmitAuditKeyComplaint` (signed by a drawn member's current ACTIVE
       service address while `result == UNSPECIFIED` and
       `current_height <= vote_deadline_height`, verified against
       `AnchorPanelRoundState.member_recipient_pubkeys`) immediately closes the
       round and records a Worker timeout with reason
       `ANCHOR_TIMEOUT_REASON_V1_KEY_DELIVERY_DEADLINE`.
     - If a valid manifest was delivered but `>= Q` panel members later reveal
       `UNAVAILABLE` (including peer-package deterministic recomputation
       mismatch detected after decrypting `K_epoch`, or DA unavailability), the
       round closes with `ANCHOR_TIMEOUT_REASON_V1_PANEL_UNAVAILABLE`, entering
       the identical late-submission / timeout-forfeiture path.
     - Proof, opening, or `K_mat` commitment fraud still votes `REJECT`.
   - **Challenge (`REAUDIT`) rounds**:
     - Any frozen member task that already closed `NO_VERDICT` in the initial
       round remains finalized `NO_VERDICT` and is NEVER mutated or reopened by
       missed key delivery, an upheld `MsgSubmitAuditKeyComplaint`, or a
       `>= Q` `UNAVAILABLE` quorum.
     - For each non-finalized member with `provisional_verdict == REJECT`, missed
       `key_delivery_deadline_height`, an upheld `MsgSubmitAuditKeyComplaint`, or
       a `>= Q` `UNAVAILABLE` quorum leaves `provisional_verdict == REJECT`
       standing (finalizes `REJECT`; no Worker timeout override).
     - For each non-finalized member with `provisional_verdict == PASS`:
       - missed `key_delivery_deadline_height` or an upheld
         `MsgSubmitAuditKeyComplaint` overturns provisional `PASS` and records a
         Worker timeout (`ANCHOR_TIMEOUT_REASON_V1_KEY_DELIVERY_DEADLINE`),
         refunding the challenge opener's bond/fee;
       - a `>= Q` `UNAVAILABLE` quorum (DA unavailable or peer-package mismatch
         after valid manifest delivery) overturns provisional `PASS` and records
         a Worker timeout (`ANCHOR_TIMEOUT_REASON_V1_PANEL_UNAVAILABLE`),
         refunding the challenge opener's bond/fee.

## 7. Salted On-Chain Commitments and Salt Delivery

To prevent dictionary attacks on public chain state for encrypted orders:

1. **Generation parameters (`TRUEOPEN_SALTED_GENERATION_PARAMS_V1` + post-encryption
   `order_digest`-bound `SaltedGenerationParamsAttestationV1`)**:
   `TaskOrderV3.generation_params.decoding_params.stop_sequences` and
   `stop_token_ids` MUST be empty on chain. Acyclic signing order:
   1. The user serializes `EncryptedInputEnvelopeV1` (`schema_version = 1`,
      `user_input_payload`, `canonical_full_generation_params_json`, 32-byte
      `generation_params_salt` — no attestation inside the ciphertext) and
      encrypts it under `K_in` to obtain `input_hash = SHA256(ciphertext)` and
      `input_size_bytes`.
   2. The user builds `TaskOrderV3` (redacted `generation_params`, `input_hash`,
      `input_size_bytes`, `input_key_commitment`), fixing `order_digest =
      TRUEOPEN_TASK_ORDER_V3(order)`, and signs `SignedOrderV2`.
   3. The user computes `salted_generation_params_digest`, signs
      `SaltedGenerationParamsAttestationV1` (EIP-712 over `(chain_id, task_id,
      order_digest, input_key_commitment, salted_generation_params_digest)`
      using the exact same signer as `SignedOrderV2`), and submits it in
      `OpenTaskHeader.salted_generation_params_attestation`.
   4. The Builder forwards the attestation to the Worker on chunk 0 of
      `DispatchInputResponseV1` (field 13); **before executing inference**, the
      Worker MUST verify `attestation.order_digest == ticket.task_hash`,
      `attestation` EIP-712 signature recovery,
      `TRUEOPEN_SALTED_GENERATION_PARAMS_V1` against the decrypted
      `EncryptedInputEnvelopeV1`, and that stripping `stop_sequences` and
      `stop_token_ids` reproduces `TaskOrderV3.generation_params` (refusing with
      `InputUnavailableClaimV1(reason = ENVELOPE_PARAMS_MISMATCH, delivered_attestation_digest)`
      — forbidding `shared_secret_proof` — on mismatch, and otherwise committing
      `salted_generation_params_digest` in `InputReadyAckV1` field 9).
   5. At `MsgRecordDispatch` admission, the Builder supplies that attestation in
      `MsgRecordDispatch.salted_generation_params_attestations` (mandatory for
      every encrypted `DispatchEntryV1`; not applicable to `TakeoverEntryV1`,
      which records no Task) AND supplies **EXACTLY ONE** of:
      `MsgRecordDispatch.winner_input_ready_acks` (fast path when received
      within `input_key_delivery_timeout_ms`) OR
      `MsgRecordDispatch.winner_silent_key_deliveries` (guarded silent-record
      path publishing `WinnerSilentKeyDeliveryState` with the SDK-authorized
      `key_package` and full `attestation`). The Keeper verifies
      `attestation.order_digest == accepted_task_hash`, matches `(task_id,
      order.input_key_commitment)`, verifies recovery of the **exact same signer**
      as `SignedOrderV2`, verifies either `InputReadyAckV1` (`salted_generation_params_digest`
      equality) or `WinnerSilentKeyDeliveryV1` (`delivery_receipt.delivered_attestation_digest`
      equality, `input_key_delivery_auth`, `handraise_root`/`worker_handraise_proof`,
      and `key_package` PoP/context), and freezes
      `TaskCoreState.accepted_salted_generation_params_digest`,
      `TaskCoreState.accepted_delivered_attestation_digest`,
      `TaskCoreState.accepted_order_signer_address`,
      `TaskCoreState.accepted_user_recipient_pubkey`,
      `TaskCoreState.accepted_input_key_commitment`, and
      `TaskCoreState.accepted_input_size_bytes` immutably on chain.
   The Worker forwards canonical `SaltedGenerationParamsForwardingV1` inside the
   encrypted A-level evidence bundle (`K_token`) and encrypted anchor opening
   (`K_mat`). Verifiers and auditors without access to `input_ciphertext`
   authenticate hidden stop settings by checking:
   (a) `forwarding.attestation.order_digest == TaskCoreState.accepted_task_hash`,
       recovers `TaskCoreState.accepted_order_signer_address`, and equals
       `TaskCoreState.accepted_salted_generation_params_digest`,
   (b) `TRUEOPEN_SALTED_GENERATION_PARAMS_V1(chain_id, task_id, canonical_full_generation_params_json, generation_params_salt) == TaskCoreState.accepted_salted_generation_params_digest`, and
   (c) stripping `stop_sequences` and `stop_token_ids` from
       `canonical_full_generation_params_json` reproduces
       `TaskAssignmentState.generation_params_digest` under
       `TRUEOPEN_TASK_GENERATION_PARAMS_V1`:
   ```text
   salted_generation_params_digest = H_FIELDS_V1(
     "TRUEOPEN_SALTED_GENERATION_PARAMS_V1",
     chain_id, task_id, canonical_full_generation_params_json,
     generation_params_salt)
   ```
2. **Worker token commitment (`TRUEOPEN_SALTED_WORKER_TOKEN_COMMITMENT_V1`)**:
   Replaces unsalted `TRUEOPEN_WORKER_TOKEN_COMMITMENT_V1` on encrypted tasks.
   The Worker generates a random 32-byte `token_commitment_salt` and delivers it
   inside the encrypted A-level evidence manifest (`K_token`) and encrypted
   anchor opening (`K_mat`). Here `output_hash` and `output_size_bytes` bind the
   **plaintext** output MMR root and byte length (kept strictly off chain inside
   the salted commitment), while on-chain `InferReceiptV3.output_hash` and
   `output_size_bytes` commit the encrypted output frames:
   ```text
   H_FIELDS_V1("TRUEOPEN_SALTED_WORKER_TOKEN_COMMITMENT_V1",
     uint32_be(1), chain_id, task_id, accepted_task_hash,
     worker_operator_address_raw20, generation_params_digest,
     evidence_schema_hash, plaintext_output_hash, uint64_be(plaintext_output_size_bytes),
     uint64_be(output_leaf_count), uint32_be(finish_reason),
     uint64_be(generated_token_count), input_token_ids_hash,
     generated_token_ids_hash, uint64_be(input_token_ids_size_bytes),
     uint64_be(generated_token_ids_size_bytes),
     salted_generation_params_digest, token_commitment_salt)
   ```
3. **Worker anchor commitment (`TRUEOPEN_SALTED_WORKER_ANCHOR_COMMITMENT_V1`)**:
   Replaces unsalted `TRUEOPEN_WORKER_ANCHOR_COMMITMENT_V1` on encrypted tasks.
   The Worker generates a random 32-byte `anchor_commitment_salt` and delivers
   it inside the encrypted anchor opening (`K_mat`):
   ```text
   H_FIELDS_V1("TRUEOPEN_SALTED_WORKER_ANCHOR_COMMITMENT_V1",
     uint32_be(1), chain_id, task_id, accepted_task_hash,
     worker_operator_address_raw20, evidence_schema_hash,
     anchor_commit_ciphertext_hash, uint64_be(anchor_commit_ciphertext_size_bytes),
     anchor_commit_plaintext_hash, uint64_be(anchor_commit_plaintext_size_bytes),
     anchor_commitment_salt)
   ```
4. **Two-step commitment list (`TRUEOPEN_SALTED_ANCHOR_KV_LIST_V1`)**:
   Replaces unsalted `TRUEOPEN_ANCHOR_KV_LIST_V1` on encrypted tasks with
   `sampling_mode == 1`. The Worker generates a random 32-byte `kv_list_salt`,
   encrypts the `plaintext_len = 32 * rows` list under `K_mat`
   (`artifact_index = 1`, `artifact_id = "commitment_list"`), records `list_hash`
   and the exact ciphertext size
   `list_size_bytes = plaintext_len + 16 * max(1, ceil(plaintext_len / 65536))`
   via `MsgSubmitAnchorCommitmentList`, and delivers `kv_list_salt` inside the
   encrypted anchor opening (`K_mat`):
   ```text
   list_hash = H_FIELDS_V1("TRUEOPEN_SALTED_ANCHOR_KV_LIST_V1",
     chain_id, task_id, uint64_be(rows), kv_list_salt, kv_list_bytes)
   ```

## 8. Conformance Vectors

`testdata/v1/task/content_encryption_v1.json` pins:
- `TRUEOPEN_DATA_KEY_COMMITMENT_V1` across all 6 `KeyUsageV1` values (including
  cross-verified Go/TypeScript golden digests),
- `TRUEOPEN_KEY_PACKAGE_CONTEXT_V1`, `TRUEOPEN_ANCHOR_EPOCH_KEY_CONTEXT_V1`,
  `TRUEOPEN_KEY_PACKAGE_POP_V1`, `TRUEOPEN_KEY_PACKAGE_V1`,
  `TRUEOPEN_SHARED_SECRET_DLEQ_V1`, `TRUEOPEN_AUDIT_RECIPIENT_KEY_POP_V1`,
  `TRUEOPEN_ANCHOR_EPOCH_EPHEMERAL_IKM_V1`,
  `TRUEOPEN_ANCHOR_KEY_PACKAGE_MANIFEST_V1`, and `TRUEOPEN_KEY_COMPLAINT_ID_V1`,
- Real RFC 9180 HPKE Base-mode (`DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 /
  AES-256-GCM`) seal/open round-trips, real key-prefixed P-256 Schnorr PoP
  verification, real Chaum-Pedersen DLEQ shared-secret extraction & on-chain
  complaint decryption, and multi-recipient deterministic epoch ephemeral key
  recomputation derived end-to-end from `epoch_key`,
- `TRUEOPEN_DATA_SEGMENT_AAD_V1` (full AES-256-GCM boundary vectors for
  plaintexts of lengths `0`, `1`, `65536`, and `65537` bytes, plus distinct
  `artifact_index` isolation), `TRUEOPEN_ANCHOR_EPOCH_SEGMENT_AAD_V1`
  (`epoch_manifest` and `proof_package`),
  `TRUEOPEN_ANCHOR_MATERIAL_KEY_WRAP_AAD_V1` (on-chain 48-byte
  `wrapped_material_key` per frozen epoch member),
  `TRUEOPEN_OUTPUT_FRAME_AAD_V1`, and `TRUEOPEN_CIPHERTEXT_OUTPUT_MMR_V1`
  (multi-frame root and `CiphertextFrameProofV1` inclusion verification),
- All 5 salted commitment & attestation domains
  (`TRUEOPEN_SALTED_GENERATION_PARAMS_V1`,
  `TRUEOPEN_SALTED_GENERATION_PARAMS_ATTESTATION_V1`,
  `TRUEOPEN_SALTED_WORKER_TOKEN_COMMITMENT_V1`,
  `TRUEOPEN_SALTED_WORKER_ANCHOR_COMMITMENT_V1`,
  `TRUEOPEN_SALTED_ANCHOR_KV_LIST_V1`),
- Semantically self-consistent signed off-chain dispatch/encryption vectors
  (all 6 new signed messages, encrypted `StandingHandraiseV1` schema 2,
  encrypted `DispatchInputResponseV1`, encrypted `BuilderSyncOutputV1`, and
  encrypted `VerifierAssignmentNotifyV1` with frozen `SelectedVerifierV1.recipient_pubkey`).
