# Diffusion step sampling of the anchor audit (V1)

Status: additive contract. Nothing here is used until a network registers a
diffusion profile; text profiles, their tasks and their anchor audits are
unchanged.

Image and video generation models are verified by the anchor audit with
anchor commitment schema version 3. The Worker commits to every denoiser
output of the request and to the delivered file; an audited task's Worker
publishes the opening, and a Verifier panel recomputes two sampled steps and
requires them to be bit for bit equal. Who checks what, and how a recomputed
step is compared, is the step checker's (`ivc`) business; this page fixes what
the chain, the Builders, the SDK and the Workers exchange.

Speech generation (`SPEECH_GENERATION`, task type 8) uses the same profile
class, order, receipt, opening and panel; what differs for it is in
`docs/ANCHOR_SPEECH_GENERATION_V1.md`.

```
order: max_output_tokens = W (work units of the chosen spec)
  -> Worker generates; commits the Merkle root of the denoiser outputs and the file
  -> uploads the file, its signed receipt and the file's Merkle path to the Task Builders
  -> a Task Builder checks the file against the receipt, then submits the receipt
  -> receipt accepted: file released to the user; the audit coin is drawn as for any anchor task
  -> selected: two raw sample values recorded; Worker records the opening (one step)
  -> Verifier panel: PASS / REJECT / UNAVAILABLE / abstain with a reason
```

## 1. Gate

| Layer | Rule |
|---|---|
| Profile | `runtime_class = DIFFUSION_STEP_SAMPLE_V1`. The evidence schema has exactly one requirement: `WORKER_ANCHOR_OPENING` with `commitment_schema_version = 3` and a `registration_hash`. Section 2 lists every other field. |
| Task | Every task of such a profile is audited by anchor only: round 1 draws no logprob Verifier, and an unselected task settles as passed, as for any anchor-only task. |
| Audit | An audit of version 3 is always judged by a Verifier panel (`audit_mode = 2`), whatever the network's `anchor_audit_mode`, so validator votes and direct audit results are refused for it as for any panel audit. An order is admitted only when the task parameters, read in panel mode, pass every check of that mode: `anchor_panel_size` in 1..15, `anchor_panel_threshold = ceil(2 x size / 3)`, `anchor_panel_vote_window_blocks >= 2`, and `cleanup.task_terminal_summary_retention_blocks` longer than the longest life of a panel audit. |
| Payload | Plaintext orders only: an order with `accepted_payload_mode` other than PLAINTEXT is refused at admission. |

No parameter is added. A network that serves diffusion profiles needs a
`generation.max_output_tokens` at least the largest W it opens, a timeout table
with an entry covering that W, and an `anchor_open_window_blocks +
anchor_proof_window_blocks` long enough to write and register the largest
opening file.

## 2. Profile registration

A diffusion profile has the same fields as a text profile; the runtime class
selects the values the Keeper accepts.

| Field | Diffusion value |
|---|---|
| `runtime_class` | `DIFFUSION_STEP_SAMPLE_V1` |
| `task_types` | non-empty, strictly ascending, a subset of {`IMAGE_GENERATION` (5), `VIDEO_GENERATION` (7)} |
| `generation_type` | `SAMPLED` |
| `required_top_k` | 0 |
| `tokenizer_hash` | the bundle hash of the text encoder's tokenizer files (`TOKENIZER` role), by the text rule; 32 bytes, non-zero |
| `schema_hash` | `H_V1("TRUEOPEN_DIFFUSION_COMPONENT_SCHEMA_V1", canonical_json_v1(component_schema))` (section 2.1): input one JSON component (UTF-8, required, the input of section 4.2); output one IMAGE/PNG or VIDEO/MP4 component per declared task type, in task type order |
| `tool_call_parser`, `reasoning_parser` | empty |
| `verification_profile.judgment_function_version` | `IVC_STEP_SAMPLE_V1` |
| `verification_profile.canonical_encoding_version` | `RAW_FILE_SHA256_V1` |
| `verification_profile.metric_aggregate_proof_version` | empty string |
| `verification_profile.verification_mode` | `SINGLE_SAMPLE` |
| `verification_profile.token_scope`, `metrics.numeric_scale` | `UNSPECIFIED` (0) |
| `include_generated_special_tokens`, `include_prompt_tokens`, `include_padding_tokens`, `require_output_token_ids`, `require_finish_reason` | all false |
| `verification_profile.metrics` | all four `compare_*` false, `compared_top_k = 0` |
| `verification_profile.evidence_schema` | `schema_version = 1`; one requirement `(WORKER_ANCHOR_OPENING, 3, max_encoded_size_bytes, registration_hash)`; `max_encoded_size_bytes` at least the largest opening file of the registered specs; `registration_hash` the model id of section 3 |
| `verification_thresholds` | all zero |
| `batch_verification` | disabled, all zero (as for text) |
| `pricing_profile` | `initial_output_price` and `min_order_value` per million work units (section 4.1) |
| `timeout_bootstrap_profile` | sized for the largest W |
| everything else | as for text |

Registration rules that change for a diffusion profile, in the Keeper's order:

1. The runtime class, judgment, canonical encoding and aggregate proof
   identifiers are exactly the values above; `generation_type = SAMPLED`; both
   parsers empty; pricing checks as for text.
2. `required_top_k = 0`, the metric flags false and `compared_top_k = 0`,
   token scope and numeric scale UNSPECIFIED, the five include/require flags
   false, every threshold zero, `SINGLE_SAMPLE` with batch verification
   disabled and zero.
3. `task_types` as above; resource tier and minimum stake as for text.
4. The evidence schema is required and its hash is recomputed by the single
   `TRUEOPEN_EVIDENCE_SCHEMA_V1` producer; exactly one requirement, of the form
   above, with `max_encoded_size_bytes > 0` and a 32-byte non-zero
   `registration_hash`. The Keeper never fetches the registry or checks what
   the hash commits to.

A new profile version keeps the runtime class of the model's previous
version: a model never moves between text and diffusion, since the nodes that
declared support for it would be dispatched orders they cannot run.

A text profile must not use commitment schema version 3 or declare
`IMAGE_GENERATION` or `VIDEO_GENERATION`; a diffusion profile must not require
text evidence or declare a text task type. The projection, the registration
digest and the evidence schema hash use the same encodings for both; the
values differ, so no text profile hash changes.

The manifest is `DiffusionModelProfileManifestV1` (section 8), hashed under
`TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1`.

### 2.1 Component `schema_hash` (`TRUEOPEN_DIFFUSION_COMPONENT_SCHEMA_V1`)

A diffusion or speech profile's `schema_hash` is framed under
`TRUEOPEN_DIFFUSION_COMPONENT_SCHEMA_V1` with `H_V1` (`TRUEOPEN_FRAME_V1` ||
`u32_be(len(domain))` || `domain` || `u64_be(len(payload))` || `payload`):

```
schema_hash = H_V1("TRUEOPEN_DIFFUSION_COMPONENT_SCHEMA_V1", canonical_json_v1(component_schema))
```

where `component_schema` is the sorted-key compact UTF-8 JSON object:

```json
{
  "input": {
    "encoding": "UTF-8",
    "format": "JSON",
    "required": true,
    "spec": "<input_spec_id>"
  },
  "outputs": [
    {
      "format": "<output_format>",
      "modality": "<modality>",
      "task_type": "<task_type>"
    }
  ]
}
```

- `input.spec` is `"ANCHOR_DIFFUSION_STEP_SAMPLING_V1_S4_2"` for image/video
  diffusion profiles (section 4.2) and `"ANCHOR_SPEECH_GENERATION_V1_S3"` for
  speech profiles (`docs/ANCHOR_SPEECH_GENERATION_V1.md` section 3).
- `outputs` lists one entry per declared `task_types` element in ascending
  `TaskType` enum order:
  - `IMAGE_GENERATION` (5): `{"format": "PNG", "modality": "IMAGE", "task_type": "IMAGE_GENERATION"}`
    (yielding `0x030219a8b91b26197f17fda5f49a89aeb2a5822da15e08131b2d208f3f2b1b53`);
  - `VIDEO_GENERATION` (7): `{"format": "MP4", "modality": "VIDEO", "task_type": "VIDEO_GENERATION"}`;
  - `SPEECH_GENERATION` (8): `{"format": "WAV", "modality": "AUDIO", "task_type": "SPEECH_GENERATION"}`.

Published conformance vectors: `testdata/v1/hub/diffusion_component_schema_v1.json`.

## 3. Step checker registry and model id

The step checker keeps its registration in one JSON file, the registry:

```
{
  "format": "ivc-registry-1",
  "env_class_id": "<64 lowercase hex>",     the checker's environment class
  "env_class": {...},                       GPU model, software, flags, checker code
  "models": { "<entry name>": <entry>, ... },
  "model_ids": { "<entry name>": "<64 lowercase hex>", ... }
}
```

An entry holds the weight files with their hashes, the scheduler, the golden
runs and the spec list. Two members are read outside the checker:

- `specs`: each spec has `width`, `height`, `frames` (null for an image),
  `steps` (at least 2), `batch_cap` and, when it is open, `work_units` (W, a
  positive integer). W is the spec's batch-1 time on the registered GPU from
  generation to the encoded file, in units of 10 ms, rounded up. W values are
  unique within an entry; a spec without W is not open.
- `calls_per_step`: the number of denoiser calls per step, which places the
  file leaf (section 4.4).

```
model_id(entry) = SHA-256(checker_canonical_json([env_class_id, entry]))
```

Checker canonical JSON sorts object keys, writes no whitespace, writes
integers in shortest decimal form, `true`, `false` and `null` as such, and
escapes in strings only `"`, `\` and U+0000..U+001F (`\b`, `\t`, `\n`, `\f`,
`\r` in short form, the others as lowercase `\u00xx`). Every other character,
non-ASCII and U+2028/U+2029 included, is written as raw UTF-8. It differs from
wire canonical JSON in allowing null and in leaving U+2028 and U+2029
unescaped. So that every language reproduces it, an entry contains no
floating-point number, no integer outside +-2^53 and only ASCII object keys.

A version-3 Profile's `registration_hash` is the model id of exactly one entry:
it pins the profile version to one environment class and one spec list. Any
change of the entry or of the environment class (a new spec, a changed W, other
software or flags) changes the model id and needs a new profile version. A
reader takes the registry from the manifest's `ivc_registry` block, checks the
SHA-256 of the file bytes, recomputes the model id of the named entry and uses
it only when it equals `registration_hash`. The download follows the
obligations of `docs/MANIFEST_RETRIEVAL_V1.md`. An entry names further files
by a `file` path relative to the registry: the scheduler tables (`sched`) and
the challenge test references (`golden`). The path is one or more plain path
segments (no `..`, no leading `/`, no scheme); a reader resolves it against
the registry's location, fetches it under the same obligations and accepts it
only when its SHA-256 equals the entry's `sha256`. The model id commits to
`env_class_id` only, so a reader that relies on `env_class` (a panel member
deciding whether it can check the class) first checks that `env_class_id` is
the SHA-256 of the checker canonical JSON of `env_class`; `env_class` obeys the
same restrictions as an entry.

## 4. Orders, receipts and delivery

### 4.1 Order

| Field | Value |
|---|---|
| `task_type` | `IMAGE_GENERATION` or `VIDEO_GENERATION`, declared by the profile |
| `generation_params.max_output_tokens` | W of the chosen spec |
| `generation_params.max_output_duration` | W x 10 (milliseconds). It only satisfies the positive-value rule: generation is never cut by it, only by the inference timeout |
| `generation_params.decoding_params` | `sampling_enabled` false, `temperature_milli` 0, `top_p_ppm` 1000000, `top_k` 0, `seed` 0, both penalties 0, `repetition_penalty_ppm` 1000000, no stop sequences and no stop token ids |
| `output_budget_bucket` | any positive value; the timeout is looked up by W |
| `accepted_payload_mode` | PLAINTEXT |

The generation params canonical JSON writes the task type as
`"IMAGE_GENERATION"` or `"VIDEO_GENERATION"`. Price, budget reservation,
timeout and Worker liability follow W exactly as they follow
`max_output_tokens` for text: the inference charge is
`floor(W x price_bid / 1e6)`, and `price_bid`, the profile reference price and
`min_order_value` are per million work units. The SDK shows the receipt's count
as work units, never as tokens.

The dispatch Builder dispatches an order only when W is the W of a spec of the
profile's entry and that spec matches the task type (section 4.3), the input is
valid (section 4.2), the full request passes the checker's request check, and
the timeout found for W covers generation, upload and check and the receipt's
inclusion at the current block time. A Worker that receives an order with no
full request (W names no spec of the entry, or a spec of the other task type)
rejects it with `INVALID_TICKET`, which the performance counters do not count
as a reject; a Worker that cannot run the spec rejects it with
`PROFILE_UNAVAILABLE`, which they count. Before it accepts, the Worker reads
the order's input with an offer-stage read (`PHASE1_CONTRACT.md`,
"Offer-stage input read") and builds the full request with its own input
rules and its step checker's; an input that gives none is refused
`INVALID_TICKET` too, so a Builder whose input rules drifted from the
Workers' costs no Worker a timeout. When the read or the check cannot finish
in the accept window the Worker answers as before, and the input is checked
when the request is built.

### 4.2 Input

The order input is one UTF-8 JSON object with exactly four members:

| Key | Type | Rule |
|---|---|---|
| `prompt` | string | not empty |
| `negative_prompt` | string | may be empty; never omitted or null |
| `seed` | string | a decimal integer in [0, 2^63), digits only, no leading zero except `"0"`. A string keeps it exact in JavaScript. The SDK draws it before signing when the user gives none |
| `guidance_milli` | integer | guidance x 1000, in (1000, 20000] |

`input_hash` is the SHA-256 of the exact input bytes, as for every order. The
input is parsed, never re-encoded: whitespace, member order and string escapes
are free. It is refused for the first rule it breaks, in this order:

1. `invalid_utf8`: the bytes are not UTF-8.
2. `not_json`: not exactly one JSON value (RFC 8259): a byte order mark,
   trailing data or a syntax error.
3. `not_object`: the value is not an object.
4. `duplicate_key`: a member name appears twice. Names are compared after
   their escapes are decoded, here and below.
5. `unknown_key`: a member other than the four; then `missing_key`: one of
   the four is absent.
6. `wrong_type`: `prompt`, `negative_prompt` or `seed` is not a string, or
   `guidance_milli` is not an integer (null, a fraction or an exponent is not).
7. `invalid_utf8`: a string escape decodes to an unpaired surrogate.
8. `prompt_empty`, then `seed_format`, then `seed_range`, then
   `guidance_range`.

### 4.3 Full checker request

The SDK, the Builders, the Worker and every panel member build the request
they hand to the step checker by the same rule; nothing of it but the four
input members comes from the input:

| Request member | Source |
|---|---|
| `model` | the name of the registry entry whose model id is the profile's `registration_hash` |
| `width`, `height`, `frames`, `steps` | the spec of that entry whose `work_units` equals the order's W; it must match the task type: `frames` null for `IMAGE_GENERATION`, not null for `VIDEO_GENERATION` |
| `request_id` | the 64 lowercase hex characters of `task_id`, without `0x` |
| `prompt`, `negative_prompt` | the input |
| `seed` | the input's decimal string, as a JSON integer |
| `guidance` | `guidance_milli / 1000` as an IEEE 754 binary64 number |

A task whose W names no spec of the entry, or a spec of the other task type,
has no request. The request is never hashed, so its JSON form is free (member
order, whitespace, `20` or `20.0` for guidance); only the values above matter.
The vectors write it in checker canonical JSON to compare values.

### 4.4 Receipt and delivery

The receipt is an ordinary `InferReceiptV3`:

| Field | Value |
|---|---|
| `output_hash` | SHA-256 of the delivered file's exact bytes (PNG or MP4), not an MMR root |
| `output_size_bytes` | the file's length |
| `output_leaf_count` | 1 |
| `generated_token_count` | the order's `max_output_tokens` (W); no Verifier recounts it |
| `required_evidence_commitments` | exactly one: `WORKER_ANCHOR_OPENING`, `evidence_hash_or_root` the step checker's Merkle root, `encoded_size_bytes` the opening file's size, at most the profile's `max_encoded_size_bytes` |

The Worker never submits the receipt itself. It uploads the delivered file
whole with `nexus.v1.IngressAPI/UploadTaskResultObject` as OUTPUT
(`content_hash` = `output_hash`; `media_type` `image/png` for
`IMAGE_GENERATION`, `video/mp4` for `VIDEO_GENERATION`), with the signed receipt
in `infer_receipt` and the file's audit path in `output_file_path`: to the
dispatch Builder before the dispatch record is accepted, and to every Task
Builder after it. The dispatch Builder is always the first Task Builder, so it
never needs a second upload. Before the record it accepts the upload only when
the receipt's `task_hash` and `dispatch_ticket_hash` name its live dispatch
attempt, holds the receipt until the record is accepted, and discards file and
receipt if the record is refused or the attempt replaced. A Task Builder:

1. checks that the file's SHA-256 and size equal `output_hash` and
   `output_size_bytes`;
2. checks that `output_file_path` links the file to the receipt's anchor root
   (below);
3. checks the receipt as for any receipt, including `generated_token_count`
   equal to W;

and only then answers the upload with `output_confirmation`, its signed storage
confirmation of the OUTPUT object (its `retention_until_height` at least the
usual retention), submits `MsgSubmitInferReceipt` and keeps the file unchanged.
The confirmation is signed over the verified object, which stays `STORED` in
the metadata until the chain accepts the receipt and is `READY` after. A retry
of the same object and receipt is idempotent and returns the same confirmation;
another `output_hash` or receipt for the task is refused once one is accepted.
The confirmation is off-chain evidence of delivery for governance: nothing on
chain reads it, and if no Task Builder submits the receipt before the inference
deadline the task fails as a Worker timeout, as for any task. The chain accepts such a receipt only from a Task
Builder's current service address. The file is released to the user only after
the chain has accepted the receipt, and kept until the task's anchor audit ends
(for an unselected task, until the coin is drawn), never shorter than the usual
retention.
`FetchTaskData(OUTPUT)` returns the file's bytes; its metadata has no
`chunk_lengths` and no Fin, and `SubscribeOutput` streams no output frames for
such a task. The user checks the file's SHA-256 against the accepted
`output_hash`. Besides the original user, a Task Builder serves the task's
INPUT and OUTPUT to every member drawn into a panel round of the task's anchor
audit (the `members` of `AnchorAuditState.panel_rounds`, as `QueryAnchorAudit`
returns them), authenticated as CORTEX_SERVICE: a member needs the input to
build the request and the file to check it. The Worker serves the input too
(section 6), so withholding it cannot block an audit.

The file leaf and its path:

```
file_leaf  = SHA-256(0x00 || "IVC1" || 0x04 || u32_be(len(request_id)) || request_id
                     || u32_be(0) || SHA-256(file))
n          = steps x calls_per_step + steps + 2         leaves in the tree
m          = steps x calls_per_step + steps + 1         index of the file leaf
node       = SHA-256(0x01 || left || right)
```

The tree is the RFC 6962 Merkle tree over the n leaves (split at the largest
power of two smaller than the count), and `output_file_path` is the RFC 6962
audit path of leaf m: sibling hashes from the leaf up. The root recomputed from
the leaf and the path by RFC 9162 section 2.1.3.2 must equal the receipt's
anchor root. `request_id` is the one of section 4.3, `steps` and
`calls_per_step` those of the spec and the entry.

## 5. Sampling

The audit rate, the coin and the slashable bond are those of every anchor
audit. A selected task's two positions are drawn at the same time, from the
same `sample_beacon`, which is produced only after the receipt was accepted:

```
h            = SHA-256("IVC-SAMPLE-1" || sample_beacon || request_id)
positions[0] = u64_be(h[0:8])
positions[1] = u64_be(h[8:16])
```

`sample_beacon` is its 32 raw bytes and `request_id` the ASCII of section 4.3,
both concatenated without length prefixes (to equal the checker's own
derivation, not `H_FIELDS_V1`). The chain records both values in this order,
neither sorted nor required to differ, and does not reduce them: it does not
know S. A verifier maps them to steps with the spec's step count S (at least 2):

```
half          = floor(S / 2)
sampled_steps = [positions[0] mod half, half + positions[1] mod (S - half)]
```

The two steps always differ, one in each half of the run.

## 6. Opening

There is one submission. By `opening_deadline_height`, which for version
3 equals `proof_deadline_height` = the sampling height +
`anchor_open_window_blocks` + `anchor_proof_window_blocks`, the Worker sends
`MsgSubmitAnchorOpening` with:

- `positions` equal to the audit's two recorded values, one by one in recorded
  order;
- `opening_hash`, `opening_size_bytes`: the SHA-256 and size of the opening
  file, which every panel member checks the fetched file against;
- `opening_uri`: where the file is served, under the audit's `da_uri_prefix`
  when one was frozen (with none frozen the URI is free, but a file that cannot
  be fetched is still the Worker's);
- `anchor_commit_uri`: where the Worker serves the order's input bytes, under
  the same prefix rule. Version 3 has no separate anchor material, so the field
  carries the input's location; a member checks the bytes against the order's
  `input_hash`.

Every accepted opening also writes `worker_proof_hash`,
`worker_proof_size_bytes`, `worker_proof_uri` and `worker_proof_height` from
it and emits `EventAnchorProofRecorded`, exactly as an accepted proof would, so
the panel starts. `MsgSubmitAnchorProof` is refused for version 3. After a
Worker timeout, within the late window, a Worker that never recorded an opening
may record one, and a Worker whose opening is recorded may send it again, at
the same or new URIs (hash and size unchanged); either is the late proof and opens the late
round. The opening file and the input are served by the Worker, never by a
Builder, and kept until the audit is final.

## 7. Panel votes

Panel candidates, the draw, commit and reveal, closing, thresholds and the
reject backing rule are those of every panel round. A member raises its hand
only for a task it can check: its step checker runs the profile's environment
class, it can run the spec, and it can finish within the vote window. It reads
the input from the Task Builders or `anchor_commit_uri`, the opening file from
`opening_uri` and the delivered file from the Task Builders, checking each
against the chain's hash, and checks in this order; the first check that does
not hold decides the vote:

1. input: none matching `input_hash` from either source: UNAVAILABLE.
2. request (section 4.3): none can be built, or the checker refuses it:
   abstain, REQUEST_INVALID.
3. opening file: cannot be fetched after retries, or does not match
   `opening_hash` and `opening_size_bytes`: UNAVAILABLE.
4. opening: does not parse or does not rebuild the anchor root, or its
   structure does not match the registry: REJECT.
5. the two sampled steps: REJECT if one differs.
6. the pixels or frames the member decodes: REJECT if they differ from the
   committed hash.
7. the receipt's `output_hash` against the file hash the opening commits:
   REJECT if they differ, since the Worker signed both.
8. delivered file: no Task Builder serves one matching `output_hash`: abstain,
   GATEWAY_FILE.
9. the file's content against the member's own pixels or frames: REJECT if the
   content differs; abstain, ENCODING_ENV, if only the encoder output differs.

Otherwise PASS. A missing delivered file therefore never stops checks 4 to 7,
and an abstention for GATEWAY_FILE or ENCODING_ENV always follows passed step
and frame checks. A version-3 reveal may carry, in `ProofVerdictResultV1`:

| verdict | Position verdicts | `abstain_reason` |
|---|---|---|
| PASS | both positions, both PASS | unset |
| REJECT | both positions, each PASS, REJECT or NO_VERDICT; none needs to be REJECT | unset |
| UNAVAILABLE | none | unset |
| NO_VERDICT (abstain) | none | ENCODING_ENV, GATEWAY_FILE or REQUEST_INVALID |

UNAVAILABLE is the vote for the Worker's own material (checks 1 and 3), so a
panel that agrees on it times the Worker out as for any panel audit. Position
entries name the raw recorded values in recorded order, equal values included,
and are matched entry by entry. A REJECT from check 5 marks the differing
position REJECT, a checked equal one PASS and an unchecked one NO_VERDICT; a
REJECT from any other check marks both positions NO_VERDICT. `proof_hash` equals the opening hash. An abstention's
`TRUEOPEN_PROOF_VERDICT_RESULT_V1` preimage appends `uint32_be(abstain_reason)`
as a ninth field; every other verdict keeps the eight-field preimage.

| Abstain reason | When | Whose |
|---|---|---|
| ENCODING_ENV | the recomputed pixels or frames match but the member's encoder writes other file bytes | nobody's |
| GATEWAY_FILE | every earlier check passed, but no Task Builder serves a delivered file matching `output_hash` | the Builders' |
| REQUEST_INVALID | W names no spec of the entry or a spec of the other task type, or the input is invalid | the dispatch Builder's |

An abstention counts as revealed, so the member is not absent, and counts
toward no side: PASS, REJECT and UNAVAILABLE each still need the round's
threshold of the drawn members, and a round where they cannot reach it closes
without a decision as before. An abstaining member is never on the minority
side, is not counted reliable (the draw still counts in its performance
counters), and is not paid a seat fee: its seat goes to the treasury as an
unpaid seat. Its Verifier liability is released without credit: the release
advances neither the jail-clear count nor penalty recovery, so a member under
a penalty cannot work it off by abstaining. Version 1 and 2 reveals never carry NO_VERDICT or an
abstain reason. `AnchorPanelVoteState` and `EventAnchorPanelVote` carry the
reason so that the reasons can be counted per Builder.

## 8. Manifest

`DiffusionModelProfileManifestV1` is canonical JSON, hashed as

```
manifest_hash = H_V1("TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1", canonical_manifest_bytes)
```

A reader picks the manifest kind and domain from the profile's
`runtime_class`. The blocks:

| Block | Content | Compared with ModelProfileManifestV4 |
|---|---|---|
| `manifest_version` | 1 | V4 carries 4 |
| `identity` | `model_id`, `profile_version`, `previous_profile_version`, `display_name` | same |
| `source` | `SourceRefV1` of the weights' repository and revision | same |
| `artifacts` | `files` (path, role, size, digest), `file_manifest_hash`, `model_weight_digest`, `model_config_hash` (of `model_index.json`), `tokenizer_hash`; roles `MODEL_CONFIG`, `WEIGHT_SHARD`, `TOKENIZER`, `TOKENIZER_CONFIG`, `OTHER_REQUIRED` | no generation config, chat template, quantization config, tokenizer config hash or decode vectors |
| `model_config_summary` | architecture `diffusion`, modality `IMAGE` and/or `VIDEO`, parameter counts, data type | same shape |
| `runtime_requirements` | `runtime_class`, `required_top_k = 0`, recommended engine `ivc` and version, readiness capabilities | same shape |
| `profile_spec` | `task_types`, `generation_type`, `schema_hash`, `resource_tier`, `min_stake`, `challenge_open_window_blocks`, `require_encrypted = false` | same shape |
| `ivc_registry` | `registry_uri` (https or ipfs, the `manifest_uri` syntax), `registry_sha256` (of the file bytes), `entry` (its name), `model_id` (equal to `registration_hash`), `env_class_id` (the checker's 64-hex string) | new |
| `verification_profile`, `verification_thresholds`, `batch_verification`, `pricing_profile`, `timeout_bootstrap_profile` | the values of section 2 | same shape |
| `metadata` | display only | same |
| `output_decoding`, `tool_calling`, `reasoning_parsing` | absent | present in V4 |

Hash32 members are `0x` and 64 lowercase hex, except `env_class_id`. Every
projection field equals its manifest counterpart as for V4, and the two parser
references are always `{}`. `testdata/v1/hub/model_profile_diffusion_v1.json`
is the reference.

## 9. Vectors

- `testdata/v1/task/anchor_diffusion_v1.json`: a registry and its model ids,
  input cases (valid and one per rejection), full checker requests and the
  refusals for an unopened spec, another entry's W and a spec of the other task
  type, sample
  positions and their steps, step mapping edges (equal values, a second value
  below the first, S = 2 and S = 3), file audit paths, and the generation
  params of an image and a video order.
- `testdata/v1/hub/model_profile_diffusion_v1.json`: a diffusion profile from
  the model id through the evidence schema hash, the manifest and the
  projection to the registration digest.
- `testdata/v1/hub/diffusion_component_schema_v1.json`: `TRUEOPEN_DIFFUSION_COMPONENT_SCHEMA_V1`
  component schema canonical JSON and `H_V1` `schema_hash` vectors for image,
  video and speech generation profiles.
- `testdata/v1/task/anchor_panel_round_v1.json`: a version-3 REJECT reveal with
  a NO_VERDICT position and an abstention.
