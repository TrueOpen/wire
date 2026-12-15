# Wire Test Vectors

`v1/task/node_inventory_v1.json` publishes the GPU UUID hash, the node
inventory report's typed fields with mutation rows, and stateless validation
rejects. The signed report itself is `nexus_v1_nodeinventoryreportv1` in
`v1/task/dispatch_v1.json`. See `docs/NODE_INVENTORY_REPORT.md`.

`v1/task/token_ids_v1.json` also publishes display-only input-count derivation
cases. The 28-byte / three-generated-token example is linked to its two raw
token-ID artifacts. Invalid sizes/counts and unsigned extremes yield an
unavailable value, never a fabricated zero. See `docs/TOKEN_USAGE_V1.md`.

`v1/hub/model_support_relay_v1.json` carries the existing Hub daily-support
signing vector through the Nexus relay envelope, with a real compact low-S
signature, its chain replay fingerprint and equivalent protobuf field orders.
It freezes transport bytes, not a Nexus queue or on-chain renewal result.

`v1/task/builder_sync_v1.json` publishes typed replication signing vectors:
all five item branches, independent output progress, optional Fin/output,
canonical oneof tags and equivalent protobuf encodings with reversed fields
and explicit defaults. The low-S service signatures and canonical preimages
were independently computed in Python. Chain/group admission and prior durable
state are explicit consumer preconditions. The fixture also illustrates the
originating-role parity of keepalive probes and unchanged echo values.

`v1/task/dispatch_v1.json` includes three signed input chunks, numbered 0, 1, 2,
that reconstruct `abcdef`. Every chunk commits the same whole-input size/hash
and count. A chunk's own byte length is not the whole-input size.

`v1/task/session_key_authorization_v1.json` contains wallet and delegated
signatures over the same order digest, registered-key requests with no
SessionGrant, and admission/SET/CLEAR cases. It covers inclusive expiry,
re-registration anchor isolation, rotation, cap boundaries, zero-cap unlimited
mode, checked accumulation, rollback and accepted-task continuation. Amounts
in these cases are exact decimal strings. The current registration limit and
historical zero in update cases demonstrate that the limit is read from live
parameters; they are fixture values, not network defaults. The registered request
cases also pin state/key-before-expiry-before-method failure ordering, missing
local Task lookup and OUTPUT-only Task Data access.

`v1/task/session_key_amino_v1.json` pins registration signing bytes for creation,
SET and boolean CLEAR: canonical Amino JSON, the complete Web3 typed graph,
domain/hash/digest and a recoverable wallet signature. Byte fields in this
signing projection are Base64, not the REST Hash32 form. CLEAR is `true`, not an
empty struct; consumers must check the independent digests, not only that three
actions produce different hashes.

`v1/parser/` holds the shared parser vectors: `reasoning_qwen3_v1.json` and
`reasoning_glm47_v1.json` for `qwen3@1` and `glm47@1`
(docs/REASONING_PARSER_V1.md), and `tool_call_hermes_v1.json`,
`tool_call_qwen3_coder_v1.json` and `tool_call_glm47_v1.json` for `hermes@1`,
`qwen3_coder@1` and `glm47@1` (docs/TOOL_CALL_PARSER_V1.md). Each entry gives committed output, an optional
verified finish reason and frame splits, and the exact `reasoning_content`,
`content` and `tool_calls` every implementation must produce. Inputs that hold
U+FEFF, U+2028 or 0x7F write them as `\u` escapes so no byte is invisible in
the file.

This directory stages language-neutral wire fixtures for Node, Nexus,
Cortex, and SDK implementations.

Most `v1` files are exact-byte copies from the Node commit recorded in
`v1/manifest.json`, and name in `source_path` the file they were copied from. The
rest carry `"origin": "wire"` and were authored here because no upstream file
exists to copy; they describe in `contract_section` the public behavior a reviewer
checks them against. During bootstrap, Node keeps its existing copies and tests.
Importing these files does not change a consumer dependency or make wire
fixtures authoritative by itself.

Until consumer cutover:

- do not edit a wire fixture without updating and reviewing the Node parity;
- do not regenerate expectations from one language implementation without an
  independent wire review;
- verify file bytes against `manifest.json` before publishing a wire release.

After cutover, consumers must pin a wire release and verify these vectors
from that release rather than maintaining independent copies.

`v1/task/anchor_diffusion_v1.json` and `v1/hub/model_profile_diffusion_v1.json`
publish anchor commitment schema version 3 (image and video generation): a
synthetic step checker registry with its model ids, order input cases (valid,
and one per rejection rule in the contract's order), the step checker request
built from chain facts, sample positions with their steps, the delivered file's
audit path, the fixed generation parameters, and a diffusion profile from model
id to registration digest. `v1/task/anchor_panel_round_v1.json` adds a version-3
REJECT reveal with an unjudged position and an abstention. Values above 2^53
in these files are decimal strings. See
`docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md`.

`v1/task/anchor_speech_v1.json` publishes speech generation under the same
commitment schema version: a registry with a speech entry, order input cases
(valid, and one per rejection rule in the contract's order), the checker
request with one case per refusal, canonical WAV files, the delivered file's
audit path in a tree sized by the file's sample count, and the fixed
generation parameters. See `docs/ANCHOR_SPEECH_GENERATION_V1.md`.

## Integers above 2^53

JSON numbers in these files are exact decimal integers, and some exceed 2^53,
the largest integer an IEEE-754 double represents exactly. Today three fields
carry `18446744073709551615` (u64 max) as a bare JSON number:

- `shared/framing_v1.json`, vector `single_uint64_max`, its `uint64` field;
- `shared/params_v1.json`, the `price_hard_max` leaf of the parameter tree;
- `hub/hub_domains_v1.json`, the `upper_work_units_inclusive` leaf of a
  timeout bucket entry.

`task/v1_verifier_billing_v1.json` also carries u64 values above 2^53 as bare
numbers (`miner_reported_input_tokens` / `verifier_input_tokens` near u64 max,
`miner_duration_ms` u64 max and `scanned_duration_ms` 2^62).

A reader whose default JSON number type is a double (JavaScript
`JSON.parse`, Python with a float hook, Go decoding into `any` without
`UseNumber`) silently turns that value into `18446744073709551616`, which
then fails to encode as a u64 or encodes the wrong bytes. Decode these files
with an exact integer type: Go `json.Decoder.UseNumber` or a typed `uint64`,
Python's default `int`, or a JavaScript parser with a BigInt reviver. The
values stay numbers because existing decoders read them as numbers; changing
them to strings would break those decoders. `task/order_economics_v1.json`,
whose amounts routinely exceed 2^53, writes every amount as a decimal string.

## Phase 1 byte conformance

`v1/task/dispatch_v1.json` includes independent signing projections, real low-S
signatures and ELL2 proof, full-pool weighted ordering, operation isolation,
challenge scopes and exact typed Builder evidence linked to content/evidence/fault
IDs. `value_evidence_v1.json` pins both bounded opening payloads and digest
projections. `session_funding_amino_v1.json` freezes funding/withdrawal wallet
signatures, including boolean CLOSE. These establish bytes, not Task admission:
consumer authority, escrow and complete localnet acceptance remain required.
