# LoRA files in image orders (V1)

Status: draft. A supplement to `ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md` (below "the
base document") and `ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1.md` (below "the
reference document"); only the differences are written here. Nothing on chain
changes: no message, field, hash domain, task type or chain parameter. The chain
still sees an `IMAGE_GENERATION` order whose input is opaque bytes with an
`input_hash`; the order input names each LoRA file by its SHA-256 and strength,
so `input_hash` covers both, and the price follows W as before.

Scope: the user brings the LoRA file. Training is not part of this contract.
First users: FLUX.2 klein 4B (text to image and one reference image) and
RealVisXL V5.0 (an SDXL fine-tune), each with one or two LoRAs.

## 1. Which orders use it

An entry whose `order_input` (reference document, section 1) carries a `lora`
block takes LoRAs. An entry without the block is unchanged, byte for byte and
rule for rule.

```json
"order_input": {
  "form": "imgvid-ref-v1",
  "guidance_milli_min": 1001, "guidance_milli_max": 20000, "negative_prompt": "any",
  "reference": {"format": "png-rgb8", "width": 1024, "height": 1024, "max_bytes": 3000000},
  "lora": {
    "form": "imgvid-lora-v1",
    "max_loras": 2,
    "scale_milli_min": 1, "scale_milli_max": 2000,
    "apply": "fuse-fp32-gpu-v1",
    "file": {"format": "safetensors-lora-v1", "max_bytes": 402653184, "max_rank": 128,
             "dtypes": ["BF16", "F16", "F32"], "component": "unet",
             "targets": {"down_blocks.1.attentions.0.proj_in": [640, 640], "...": [0, 0]}}
  }
}
```

| Member | Meaning |
|---|---|
| `form` | `imgvid-lora-v1`; any other value: the reader cannot serve the entry |
| `max_loras` | the most LoRAs one order may name |
| `scale_milli_min`, `scale_milli_max` | the accepted strength range in thousandths, both ends included |
| `apply` | how the files are applied (section 6); part of the entry, so part of the model id |
| `file` | the accepted file: format (section 3), size, rank and dtypes, the component prefix of tensor names, and `targets`, the table of layers a LoRA may change, each with its weight shape `[out, in]` (every Linear layer of the denoiser) |

Each spec of such an entry carries `loras`: how many LoRAs an order for that
spec takes (1 or 2; an entry that also serves orders without LoRA does so with a
second entry without the block). Specs are still selected by W alone (base
document 4.3), so "text to image with one LoRA" and "with two LoRAs" have
different W. An entry for a model without reference images registers specs with
`references` 0 and orders carry `"reference_images": []`.

## 2. Input

One UTF-8 JSON object with exactly six members: the five of the reference
document (section 2) and

| Key | Type | Rule |
|---|---|---|
| `loras` | array of objects | each object has exactly two members: `sha256`, a string of 64 lowercase hex digits (no `0x`), the SHA-256 of the canonical LoRA file (section 3); `scale_milli`, a JSON integer (no fraction, no exponent) in `[scale_milli_min, scale_milli_max]`. **Array order is application order**; the array is never sorted |

The input is parsed, never re-encoded. It is refused for the first rule it
breaks, in the reference document's order with these changes:

1. `unknown_key` / `missing_key` count `loras` among the six members.
2. `wrong_type` also covers `loras`: not an array (null is not), an element that
   is not an object, an element with a duplicate member name, with a member other
   than `sha256` and `scale_milli` or without one of them, a `sha256` that is not
   a string, a `scale_milli` that is not an integer. It is the same step as the
   other members' types.
3. After the reference images (reference document step 7), in this order, each
   over the whole array:
   - `lora_hash_format`: a `sha256` that is not 64 lowercase hex digits;
   - `lora_scale_range`: a `scale_milli` outside the entry's range;
   - `lora_duplicate`: the same `sha256` twice;
   - `lora_count`: more than `max_loras` elements.

The file itself is never in the input (tens to hundreds of MB; the Builders'
diffusion input limit is 4 MiB). The order signs the hash and the strength, so a
Worker can change neither.

## 3. LoRA file (`safetensors-lora-v1`)

Every reader must apply the same numbers from the same bytes, so the file has one
canonical byte layout and its SHA-256 names it. Formats people publish (kohya,
diffusers/PEFT, the original FLUX.2 names, files with metadata) are converted
once, at upload (section 5.1); the conversion is not on the trust path, only the
canonical bytes are.

- **Layout**: an unsigned 64-bit little-endian header length `N`, `N` header
  bytes, the tensor data; nothing else. `2 <= N <= 1048576`.
- **Header**: one JSON object, ASCII, no whitespace except the trailing pad.
  Members sorted by name (byte order); each value is exactly
  `{"dtype":D,"shape":[...],"data_offsets":[b,e]}` with the members in this
  order; no `__metadata__`; padded with spaces (0x20) so that `8 + N` is a
  multiple of 8.
- **Data**: the tensors in header order, back to back from offset 0, row-major,
  little-endian, covering the data exactly.
- **Names** (`C` is the entry's `component`, `M` a key of `targets` whose value
  is `[out, in]`):

  | Name | Shape | dtype |
  |---|---|---|
  | `C.M.lora_A.weight` | `[r, in]` | one of `dtypes` |
  | `C.M.lora_B.weight` | `[out, r]` | one of `dtypes` |
  | `C.M.alpha` (optional) | `[]` | `F32` |

  Both `lora_A` and `lora_B` are required for every layer named; nothing else is
  allowed (no `bias`, `diff`, `diff_b`, `dora_scale`, `lora_magnitude`, no
  convolution or text-encoder layer: a layer outside `targets` is refused, never
  ignored). `1 <= r <= max_rank`. An absent alpha means `alpha = r`.
- **Values**: every element finite (no NaN, no infinity), alpha included.
- **Size**: at most `max_bytes` bytes.

A reader checks the layout by rebuilding the header from what it parsed and
requiring the same bytes. A file that breaks any rule is not a LoRA of the entry.

## 4. Full checker request

The reference document's request (section 4) plus one member and one more way to
have no request:

| Request member | Source |
|---|---|
| `loras` | the input's array, unchanged: `[{"sha256", "scale_milli"}]` in order |

After W names the spec, the task type matches and the reference count matches,
the number of LoRAs must equal the spec's `loras`; otherwise the task has no
request, `lora_count`. The dispatch Builder refuses such an order before
dispatch; a panel member that cannot build the request abstains
`REQUEST_INVALID`, as in the base document.

## 5. Getting the files

### 5.1 The LoRA store

A content-addressed store, keyed by the SHA-256 of the canonical file. On the
devnet it is served by the Task Builders (`nexus`), all of them reading one
directory:

| Call | Answer |
|---|---|
| `PUT /v1/loras/{sha256}` with the canonical file as the body, `Authorization: Bearer <upload token>` and `X-Lora-Checked-Registrations: <hex>[,<hex>...]` | `200 {"sha256", "size", "checked": [...]}`. The store refuses a body whose SHA-256 is not the path (`400`), above 402653184 bytes (`413`), without the token (`401`). `checked` names the registration hashes (model ids, 64 hex) of the entries the uploader checked the file against with the full rules of section 3; an upload of the same bytes adds to the list |
| `GET /v1/loras/{sha256}` with a signed read (below), `X-Lora-Model-Id` and `X-Lora-Profile-Version` | `200` with the bytes, or `404`; `401` without a signed read or the upload token, `403` when the reader does not serve the profile or the file was not checked against its registration |
| `GET /v1/loras/{sha256}/meta`, signed the same way (method `/nexus.v1.LoraStore/GetLoraMeta`) | `200 {"sha256", "size", "checked"}`, or `404` |

A read is served only to a Cortex that serves the profile: the request carries
`X-Trueopen-Request-Auth`, base64url (no padding) of the JSON form of the
task-data CORTEX_SERVICE request authentication (`schema_version`, `chain_id`,
`builder_operator_address` = the store's Builder, `rpc_method`
`/nexus.v1.LoraStore/GetLoraFile`, `body_digest`, `requester_address`,
`service_authorization_nonce`, `request_nonce`, `expiry_height`, `signature`,
the byte fields as lowercase hex), signed with the requester's current service
key over the task-data request digest. `body_digest` is SHA-256 of the UTF-8
text `TRUEOPEN_LORA_FETCH_V1\n<rpc_method>\n<sha256>\n<model id>\n<profile version>`
(hashes as 64 lowercase hex, the version in decimal). The store checks the
signature, nonce and expiry against the chain, that the file's `checked` list
holds the profile's registration hash, and that the requester declared support
for the model (`ModelSupport.declared_support`: Worker or Auditor). The store
also bounds transfers (in flight, per reader, a minimum rate) and what one
uploader (`X-Lora-Uploader`) may hold and upload per hour.

The upload is the platform API's (`POST /v1/loras`): it converts the user's file
to the canonical form, checks it against the entry the user names, and uploads it
with that entry's registration hash. The returned `sha256` is what orders name.

### 5.2 Before dispatch

The dispatch Builder, after the input and the request checks, asks its store for
every LoRA of the order: a file it does not hold refuses the order with
`lora_unavailable`; a file whose `checked` list does not hold the profile's
registration hash refuses it with `lora_file`.

### 5.3 Worker

After it accepts the task the Worker fetches each file by hash from the Task
Builders' stores (any of them; bytes count only if they hash to the name), keeps
it, and generates. It serves every file it used at its data endpoint,
`<base>/lora/{sha256}`, where `<base>` is the prefix of its `opening_uri` before
`/opening/` (the same endpoint and rule as the opening and the input), **until
the audit of every task that used it is final**.

The Worker serves `<base>/lora/{sha256}` and `<base>/input/{task id}` only to
the task's panel members: the read carries `X-Trueopen-Request-Auth` as in 5.1,
with `builder_operator_address` the Worker, `rpc_method`
`/cortex.v1.WorkerData/GetLora` or `/cortex.v1.WorkerData/GetInput`,
`X-Trueopen-Task-Id` naming the task, and `body_digest` SHA-256 of
`TRUEOPEN_WORKER_DATA_V1\n<rpc_method>\n<task id>\n<name>` (`name` the file's
hash, or the task id for the input). The requester must be a member of a panel
round of the task's audit, and a LoRA must be one the task's order named. The
opening stays public. The input holds the prompt and any reference photo or
voice profile, and the file can reproduce a likeness, so neither is public.

### 5.4 Panel member

A new check between the base document's check 3 (opening) and 4: for each LoRA
of the request, the member takes the bytes from the Task Builders' stores first,
then from the Worker's endpoint; bytes count only if they hash to the name and
are at most `max_bytes` long. When no source serves a file, the vote is
`UNAVAILABLE` (the Worker must be able to serve what it used), without running
the replay. A file that has the right hash but breaks section 3 is not a LoRA of
the entry: abstain `REQUEST_INVALID` (the Builder should not have dispatched it).

### 5.5 Retention

The store keeps a file at least until the last task naming it is final; a user
who deletes a LoRA only stops new orders from naming it. The dispatch Builder
records each dispatched task against the files it names and may delete a file
once every such task is final plus a margin, or a file no task named some time
after its upload. The Worker keeps what it
used until the audits are final; a panel member may delete after it voted. A LoRA
can reproduce a person's likeness: the uploader states it has the right to use
the file; encryption would not help, since every reader needs the plain weights.

## 6. What the checker does with it

Not part of this contract, for orientation: the registered code applies the
files as `fuse-fp32-gpu-v1`, on the GPU with TF32 off. For every target layer
touched by at least one LoRA of the order: `acc = fp32(W)`; for each LoRA in the
order's list order that has the layer,
`c = fp32((scale_milli / 1000) * (alpha / r))` (IEEE double, then rounded),
`d = fp32(B) @ fp32(A)`, `d = d * c`, `acc = acc + d`; finally `W = cast(acc)`
(round to nearest even). Before the next set, or an order without LoRA, the
touched layers are copied back from a copy of the original weights. The order
of the list matters (`A+B` is not `B+A` bit for bit), and so do the precision
and the device of the merge. A Worker that left a LoRA out, used another file,
another strength or another order, merged in half precision or on the CPU, or
restored the weights by subtracting ("unfuse"), produces outputs that differ
from every member's replay at the sampled steps. Receipts, delivery, sampling,
openings and votes are unchanged.

W of a LoRA spec is the spec's generation time plus the measured worst-case
swap (read, hash, check, copy back the previous set, merge) for that many files
of the largest allowed size, in the base document's units.

## 7. Vectors

`testdata/v1/task/anchor_diffusion_lora_v1.json`, generated by the checker
(`imgvid-check tests/lora/lora_vectors.py`) for a small test entry: input cases
with the first rule broken (or the accepted LoRA list), request cases (W, spec,
reference and LoRA count), and file cases (canonical bytes accepted or the rule
broken, for a two-layer target table). Readers must agree on every case.
