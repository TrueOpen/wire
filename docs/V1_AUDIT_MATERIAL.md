# V1 audit material (C4)

The encrypted material a Worker uploads for a sampled V1 task, the receipt a
Task Builder signs for it, and the signed requests of the material plane.
Go reference: package `auditmaterial`; vectors: `testdata/v1/task/audit_material_v1.json`
(this page's constructions) and `testdata/v1/task/dispatch_v1.json` (the five
signed messages).

## Per-object key and fingerprint

A fresh `K_obj` (32 bytes) and `IV_0` (12 bytes) per task and phase.

    key_fingerprint = SHA256(ascii("TRUEOPEN_C4_AUDIT_KEY_FP_V1") || chain_id || task_id || K_obj || IV_0)

Plain concatenation, not `H_FIELDS_V1`: it is unambiguous because `chain_id`
(UTF-8) is the only variable-length part and everything after it has a fixed
length (32 + 32 + 12 bytes). The domain registry cannot list it (its framings
are `H_V1`, `H_FIELDS_V1` and the Merkle/MMR roots), so this page is its
registration. The fingerprint is signed in `SignedMaterialReceiptV1.audit_key_fingerprint`
and stored on chain in `MaterialLockState.key_fingerprint`; the chain only compares it.

## Envelope

The plaintext (a zstd-compressed tar stream, see `auditmaterial.Pack`) is cut
into chunks of 4 MiB (the last chunk may be shorter; an empty plaintext is one
empty chunk). Chunk `i` is sealed with AES-256-GCM:

    chunk_nonce(i) = IV_0 with its last four bytes XORed with uint32_be(i)
    chunk_aad(i)   = ascii("TRUEOPEN_C4_AEAD_V1") || chain_id || task_id || uint32_be(i)

The envelope is the concatenation of the sealed chunks (each 16 bytes longer
than its plaintext). Its SHA-256 is the bundle hash the chain locks. The chunk
layout follows from the envelope length alone.

## The five checks

1. envelope length and SHA-256 equal the declared (or locked) values, and every
   chunk authenticates; 2. the container unpacks and `input.bin` equals the order
   input; 3. `output.bin` equals the receipt output (media outputs) or the
   output reference checks; 4. text / ASR evidence roots recompute to the
   receipt's required evidence commitments; 5. step-sample evidence recomputes.
   A Verifier that downloads the material compares the envelope hash with the
   chain's locked hash and then runs the same checks against the chain's input
   hash, output hash and evidence commitments before it uses the material.
   For a text task the Verifier takes the output from the token ids the
   evidence roots commit to, never from `output.bin`: `output.bin` is the
   streamed text the Worker delivered, and the chain's output digest of a
   streamed task is the stream root, not a hash of those bytes.
   A Verifier's billing check re-renders input.bin with the profile's chat
   template; a rendering that differs from the Worker's committed input ids
   is sent to the reference group, never judged a mismatch, and a profile
   must not register a template that reads the clock
   (`dispatch.ChatTemplateTimeDependent`; real Qwen3 and Llama 3.x renders
   in `testdata/v1/task/v1_chat_template_render_v1.json`).
   Vectors of items 2 and 4 on a text bundle, which a Verifier and the
   holding Task Builder must answer alike:
   `testdata/v1/task/v1_material_text_evidence_v1.json`.

## Where the material is held

`MaterialLockState.holder_builder` (field 19) is the operator address of the
Task Builder that holds the locked object: the submitter's Task Builder of the
`MsgBatchAttestMaterialReceipts` item that locked it, or the
`builder_operator_address` of the self-rescued `SignedMaterialReceiptV1`. A
later lock (the re-upload) replaces it; a NOOP replay leaves it. Verifiers
send `AuditDownloadRequestV1` to this Task Builder first (its ingress from the
Hub's service descriptor), and only this Task Builder may submit
`MsgResolveMaterialDispute` for the task. A Task Builder that neither holds the
object nor keeps a copy of it (below) refuses a download with `FAILED_PRECONDITION` naming the holder rather
than ruling it unavailable. An empty value (a lock written before the field
existed) takes no ruling at all: the task runs out its windows.

### Copies

The other selected Task Builders of the task may keep a copy, so that the task
can be verified while the holder is unreachable. Copies are transport only and
change nothing on chain.

- A copy is exactly the object of `bundle_hash`, `size_bytes` and
  `key_fingerprint` in `MaterialLockState`; whoever receives one checks all
  three, so it needs no trust in its source.
- A Verifier that gets nothing from the holder MAY send the same
  `AuditDownloadRequestV1` to the task's other selected Task Builders. It
  reports the material unusable only when none of them serves it. Bytes from a
  copy that do not match the lock say nothing about the locked object: they are
  that source's failure, never a report about the material.
- A Task Builder obtains a copy with `AuditReplicaService.FetchAuditReplica`
  (`nexus/v1/audit_replica.proto`), or from the Worker: `IssueAuditUploadTicket`
  MAY accept a locked bundle, and the confirmation then answers with neither
  `receipt` nor `failed_check_item`. `ALREADY_EXISTS` means the Task Builder has
  the bundle, `FAILED_PRECONDITION` that it takes no copies.
- The audit key opens the order's plaintext. A source hands it only to a
  selected Task Builder of the task whose current ACTIVE service key signed the
  request, sealed to that registered key (`auditmaterial.SealKeyForBuilder`),
  and neither side logs it. Once Task Builders have attestation records, a source
  also requires a valid record for that key.

The sealed key is `0x01 || ephemeral public key (33, compressed) ||
AES-256-GCM(key || iv)` (94 bytes). With `d = SHA-256` over the fields domain
`TRUEOPEN_C4_SEALED_AUDIT_KEY_V1`, chain id, task id, bundle hash, source
operator, recipient operator, ephemeral and recipient public key, each prefixed
by its length as a big-endian uint64: the AES key is `HKDF-SHA256(ikm = x
coordinate of the secp256k1 ECDH point, salt = domain, info = d)`, the nonce is
zero (the key is used once) and `d` is the additional data. The test
`auditmaterial/sealed_key_test.go` pins a vector.

## Reporting the material unusable

A Verifier that cannot use the locked material reports it with
`MsgReportDataUnavailable` (V1 rules in `msg_verification.proto`;
`verify_round = 1`, empty bitmap, `evidence_kind` UNSPECIFIED):

- In the panel stage the signer is the current service address of a seat
  occupant that has not committed, before its commit deadline. In the
  reference stage it is a reference Verifier covering the task's model and
  environment class, before the reference deadline.
- `BUILDER_UNAVAILABLE`: the envelope could not be fetched from the holder,
  its SHA-256 differs from the locked hash, or it does not decrypt or unpack.
  The chain records the report (`V1DataUnavailableReportState`, one per task,
  reporter, stage and locked material; a repeat while it is open is a NOOP,
  a new report after a ruling replaces it) and emits
  `EventV1DataUnavailableReported`; the holder re-checks and rules with
  `MsgResolveMaterialDispute`. The chain accepts a ruling only from
  `holder_builder` and only on an open `BUILDER_UNAVAILABLE` report of
  `reporter_verifier` in the current stage on the current locked material.
  A seat whose commit deadline passes while its report is open is vacated
  without a miss; the miss is charged if the ruling is
  `OBJECT_VALID_FALSE_REPORT`. Without a ruling the panel and reference
  windows run as usual and the worst case is `UNVERIFIED_TIMEOUT`.
- `WORKER_EVIDENCE_INVALID`: the material unpacks and matches the chain, but
  the Worker's evidence in it is inconsistent. In the panel stage the task
  goes to the reference group at once (`REFERENCE_ARB_REASON_V1_WORKER_EVIDENCE_INVALID`);
  no re-check by the Task Builder. If the reference group then concludes
  `PASS`, a non-reference reporter is charged one miss. In the reference stage
  the report is only recorded. A false one is spared only by an
  infrastructure ruling, an outage clock already paused when it was made, or
  an outage extension used by the audit; a backlog pause is no excuse. The
  reporter keeps its in-flight slot until the task concludes.
- A seat's accepted commit withdraws its own open report. A ruling that the
  material is corrupt freezes the panel until the re-upload is locked; the
  seats then get a fresh commit window. The open reports on a recalled material are void.
  A ruling in the reference stage may answer a panel-stage report whose miss
  was deferred. Each holder's
  false-report rulings and reports left unruled at the conclusion (on the
  final material, made at least `builder_silent_outage_threshold_blocks`
  before it) are counted
  (`EventV1HolderDisputeCounted`, query `V1MaterialHolderStats`). Without a
  `holder_builder` no ruling is accepted.

## The Worker's commitment (`material_lock_rule` 1)

Everything above describes `material_lock_rule` 0, the rule of v0.7.0. Under
rule 1 the following replaces it where they differ.

- The Worker signs one `WorkerMaterialCommitmentV1` per task
  (`TRUEOPEN_V1_MATERIAL_COMMITMENT_V1`): bundle hash, size and key fingerprint.
  It names no Task Builder. It hands it to a Task Builder with
  `SubmitMaterialCommitment` before `ConfirmAuditMaterialUpload`.
- A `MsgBatchAttestMaterialReceipts` item carries the commitment's nonce and
  signature. The first valid one fixes the task's only bundle hash; another hash
  is refused. A further selected Task Builder with the same bundle is added to
  `MaterialLockState.holder_builders`; the verify window does not restart.
- `MsgRegisterAuditMaterial`: the Worker registers its bundle itself while none
  is locked. A registered task never concludes `WORKER_MATERIAL_EXPIRED`, and a
  registration in the late window ends the late window's effects at once.
- A bundle is judged against its commitment. Bytes, size or key that differ from
  it are the source's: the Verifier tries the next source and does not report
  `WORKER_EVIDENCE_INVALID`. Bytes that match it but fail checks 1-4 are the
  Worker's.
- There is no re-upload.

### Sources

A Verifier fetches the bundle from the recorded holders. The sources open, at
most once per task, when the bundle is registered without a holder, a holder
states it cannot serve it, a seat that reported `BUILDER_UNAVAILABLE` still has
no commitment after `material_no_progress_blocks` or at the end of its commit
window, or a reference Verifier reports it unavailable. From then on
(`sources_open_height`) the Verifiers may also fetch it from the Worker, at the
`SERVICE_ENDPOINT_KIND_WORKER_MATERIAL` endpoint of its service descriptor
(`cortex.v1.WorkerMaterialService`), over a connection pinned to the
descriptor's `tls_pubkey_hash`. Seats without a commitment get a fresh commit
window; accepted commitments stay.

### Conclusion `MATERIAL_UNAVAILABLE`

The user is refunded in full, the Worker is neither paid nor penalised, and no
verification fee is paid. `TaskAuditMetaState.unavailable_reason` says why.

## Step-sampled recompute (V1 panel)

A V1 panel judges an image, video or speech generation task by step slots
(`ModelAuditConfigState.step_slot_thresholds`). Every Verifier of the task
(the seats and the reference Verifiers) checks the **same** raw positions,
drawn from the panel's `step_seed`, a random value the chain records when the
material is locked (that is, after the Worker generated and uploaded it), so
the Worker cannot know them in advance and the panel's deviation and
wrong-vote rules compare like with like:

```
d  = SHA-256(ascii("TRUEOPEN_V1_STEP_SAMPLE_POSITIONS_V1") || step_seed || task_id)
p0 = uint64_be(d[0:8]),  p1 = uint64_be(d[8:16])
```

- `step_seed` is 32 non-zero bytes read from the panel (`V1AuditMaterialViewV1.panel`);
  `task_id` is 32 bytes. It is a plain SHA-256 over the concatenation, not an
  `H_FIELDS_V1` frame.
- The raw positions map to steps as in `ANCHOR_DIFFUSION_STEP_SAMPLING_V1`
  (`half = steps/2`, `s0 = p0 mod half`, `s1 = half + p1 mod (steps - half)`).
  A speech checker does not map them to steps.
- The step checker judges the positions on the bundle's `input.bin`,
  `output.bin` and `anchor-opening.ivo`. Its verdicts become the reveal's
  primary metric slots (`proof_verdict.primary_metrics_fp_1e6`,
  `metric_summary` empty): slot `i` takes position `i` (any further slot the
  last position), `0` for an explicit PASS and `1000000` otherwise when the
  checker's overall verdict is REJECT; when the overall verdict is REJECT and
  no slot came out at `1000000`, every slot is `1000000`. A model's
  `step_slot_thresholds` are set with `pass_max < 1000000 <= hard_reject_min`.
- No step-sampled profile takes V1 audits before the chain records
  `step_seed`.
- Vectors: `testdata/v1/task/v1_step_sample_positions_v1.json`; shared code
  `dispatch.V1StepSamplePositions`.

## Manual outage declarations

`MsgSetInfraOutage` keeps one row per declarer
(`V1ManualOutageDeclarationState`: the Task Builder's operator address, or the
x/gov authority). The manual outage is in force while any row has not expired.
A Task Builder's lift removes only its own row; an x/gov lift removes every
row. Operations note: rows never outnumber the active BuilderSet plus one, so
when a new declarer would exceed that, the rows of declarers that left the
active BuilderSet are evicted (`EventManualInfraOutageExpired.evicted`). An
outage declared by a Task Builder that is then removed from the set may end
early this way; while a removed Builder's own outage matters, declare it from
x/gov instead. With the V1 protocol on, the Hub's `builder_set_cap` is at most
255. `QueryV1OutageClockResponse.declarations` lists the rows; a Task Builder
in an outage checks its own row and renews by `declarer_expires_height` of the
response.

## Signed messages

`task.v1.SignedMaterialReceiptV1` (`TRUEOPEN_SIGNED_MATERIAL_RECEIPT_V1`) and the
requests `nexus.v1.AuditUploadTicketRequestV1`,
`nexus.v1.AuditUploadConfirmRequestV1`, `nexus.v1.AuditDownloadRequestV1`,
`nexus.v1.AuditReplicaRequestV1`,
`cortex.v1.FetchAuditKeyRequestV1` (`TRUEOPEN_C4_*_REQUEST_V1`), and
`task.v1.WorkerMaterialCommitmentV1` (`TRUEOPEN_V1_MATERIAL_COMMITMENT_V1`) and
`cortex.v1.FetchWorkerMaterialRequestV1` (`TRUEOPEN_V1_WORKER_MATERIAL_REQUEST_V1`),
are signed over
the canonical projection of every field but the signature, in field-number
order (`dispatch.SigningDigest`).
