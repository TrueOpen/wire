# Reference images in image orders (V1)

Status: draft. A supplement to `ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md` (below "the
base document"); only the differences are written here. Nothing on chain changes:
no message, field, hash domain, task type or chain parameter. The chain still sees
an `IMAGE_GENERATION` order whose input is opaque bytes with an `input_hash`.

First user: FLUX.2 klein 4B (text to image, and editing with one reference image,
e.g. the same character in a new scene).

## 1. Which orders use it

A step checker registry entry opts in with an `order_input` block. An entry
without it keeps the base document's four-member input unchanged, byte for byte
and rule for rule; existing entries and vectors are not affected.

```json
"order_input": {
  "form": "imgvid-ref-v1",
  "guidance_milli_min": 1000,
  "guidance_milli_max": 1000,
  "negative_prompt": "empty",
  "reference": {"format": "png-rgb8", "width": 1024, "height": 1024, "max_bytes": 3000000}
}
```

| Member | Meaning |
|---|---|
| `form` | `imgvid-ref-v1`; any other value: the reader cannot serve the entry |
| `guidance_milli_min`, `guidance_milli_max` | the accepted guidance range, both ends included. A guidance-distilled model (no CFG) registers `[1000, 1000]` |
| `negative_prompt` | `"empty"`: the negative prompt must be `""` (a model without a negative branch); `"any"`: free |
| `reference` | the one accepted reference format: PNG, 8-bit RGB, exactly `width` x `height`, at most `max_bytes` bytes |

Each spec of such an entry carries `references`: how many reference images an
order for that spec takes (`0` for text to image). Specs are still selected by W
alone (base document 4.3), so a text-to-image spec and an edit spec of the same
size have different W.

## 2. Input

One UTF-8 JSON object with exactly five members:

| Key | Type | Rule |
|---|---|---|
| `prompt` | string | not empty |
| `negative_prompt` | string | `""` when the entry says `"empty"` |
| `seed` | string | as in the base document |
| `guidance_milli` | integer | in `[guidance_milli_min, guidance_milli_max]` |
| `reference_images` | array of strings | each one a reference image in standard base64 (section 3); `[]` for text to image |

The order is otherwise the base document's (4.1). The input is parsed, never
re-encoded. It is refused for the first rule it breaks, in this order:

1. `invalid_utf8`, `not_json`, `not_object`, `duplicate_key` as in the base document.
2. `unknown_key`: a member other than the five; then `missing_key`.
3. `wrong_type`: `prompt`, `negative_prompt` or `seed` not a string,
   `guidance_milli` not an integer, `reference_images` not an array of strings
   (null is not an array).
4. `invalid_utf8`: an escape in `prompt`, `negative_prompt` or `seed` decodes to
   an unpaired surrogate.
5. `prompt_empty`, `seed_format`, `seed_range`, then `guidance_range` (outside
   the entry's range).
6. `negative_prompt_not_empty`: the entry says `"empty"` and the negative prompt
   is not `""`.
7. For each reference image in array order, the first that fails decides:
   `reference_encoding` (section 3.1), then `reference_png` (section 3.2).

The input stays within the Builders' diffusion input limit (4 MiB): one
1024x1024 reference of at most 3,000,000 bytes is at most 4,000,000 base64
characters.

## 3. Reference image

Every reader (dispatch Builder, Worker, panel member, SDK) must get the same
pixels from the same bytes. PNG decoding is exact (inflate and the row filters are
integer operations), so only the format is restricted; nothing is resized,
converted or colour-managed.

### 3.1 Encoding (`reference_encoding`)

Standard base64 (RFC 4648 section 4, alphabet `A-Z a-z 0-9 + /`) with `=`
padding, no whitespace or line breaks, not empty, and canonical: encoding the
decoded bytes again gives the same string (the unused bits of the last character
are zero). The decoded bytes are the PNG file.

### 3.2 PNG (`reference_png`)

- at most `max_bytes` bytes, starting with the PNG signature;
- chunks with valid CRCs and ASCII-letter types; `IHDR` first, exactly once,
  13 bytes; `IEND` last, exactly once, empty; no byte after `IEND`;
- `IHDR`: the registered width and height, bit depth 8, colour type 2 (RGB),
  compression 0, filter 0, interlace 0;
- no chunk other than `IHDR`, `IDAT` and `IEND`: every other chunk is refused,
  critical or ancillary, well-formed or not (`PLTE`, `gAMA`, `sRGB`, `iCCP`,
  `pHYs`, `tEXt`, `zTXt`, `tRNS`, animation chunks, private chunks, ...);
- one or more `IDAT` chunks in one run; their concatenation is one complete
  zlib stream that inflates to exactly `height x (1 + 3 x width)` bytes, with
  every row's filter type in 0..4.

The canonical reference PNG holds `IHDR`, one run of `IDAT` and `IEND` and
nothing else. The step checker decodes a reference with a general PNG decoder
that also reads ancillary chunks, and refuses some malformed ones (an empty
`gAMA`, a short `pHYs`, a `tRNS` of the wrong length, a `zTXt` with an unknown
compression method, text or ICC data inflating past 1 MiB). An order whose
reference the Task Builder and the Worker accept but the checker refuses would
time out an honest Worker, so the contract admits no other chunk at all. The
Worker also reads the input before it accepts (`PHASE1_CONTRACT.md`,
"Offer-stage input read") and has its step checker build the request: should
the rules still disagree, it refuses the order `INVALID_TICKET` rather than
accepting it. A
client re-encodes an image into this form before it signs the order (any PNG
encoder writing only the three chunks will do; the API does it for uploads).

The pixels are the unfiltered 8-bit samples. JPEG, WebP, alpha, 16-bit,
palette and grey images, and any other size, are refused: a client converts
before it signs the order, and the converted PNG is what is ordered and hashed.

## 4. Full checker request

The base document's request (4.3) plus one member, and one more way to have no
request:

| Request member | Source |
|---|---|
| `reference_images` | the input's array, unchanged (base64 strings, in order) |
| `guidance` | `guidance_milli / 1000`, so `1.0` for a guidance-distilled model |

After W names the spec and the task type matches, the number of reference images
must equal the spec's `references`; otherwise the task has no request,
`reference_count`.

The dispatch Builder refuses such an order before dispatch, with the reason, as
it refuses an invalid input (base document 4.1). A panel member that cannot build
the request abstains `REQUEST_INVALID`, as in the base document.

## 5. What the checker does with it

Not part of this contract, for orientation: the Worker and every panel member
decode the references themselves, encode them with the model's VAE at batch 1,
and the transformer sees them in every step. The committed denoiser output covers
the image tokens only (the reference tokens follow them in the transformer's
output and are not used). A Worker that used another reference, or none, produces
outputs that differ at every sampled step, so the replay of either sampled step
rejects it. Receipts, delivery (PNG), sampling (`IVC-SAMPLE-1`, two steps of S),
openings and votes are unchanged.

## 6. Vectors

`testdata/v1/task/anchor_diffusion_reference_v1.json`, generated by the
checker (`imgvid-check tests/klein/ref_vectors.py`) for a small test entry (64x64
references, at most 2000 bytes): 36 input cases with the first rule broken (or
the accepted seed, guidance and the SHA-256 of each decoded reference) and 7
request cases (W, spec, reference count). Readers must agree on every case.

## 7. P1 V1 `IVC1` `img2img` effective steps and order parameters

Entries that opt into the P1 V1 `IVC1` deferred-opening rules (without altering
existing `imgvid-ref-v1` or `imgvid-lora-v1` entries and vectors) apply the
following input, request and step-sampling rules:

1. **Order input parameters**:
   - `negative_prompt`: `null` selects the entry's registered
     `default_negative_prompt`; `""` passes an explicit empty string verbatim to
     the text encoders (never coerced to `null`).
   - `strength_milli`: optional JSON integer in `(0, 1000]` when
     `len(reference_images) == 1` (`img2img`), defaulting to the entry's
     registered `default_strength_milli` (`750`) when omitted; forbidden when
     `len(reference_images) == 0` (`txt2img`).
   - `guidance_milli`: required to match the entry's registered range (`[7000,
     7000]` for P1 `Illustrious-XL 2.0`).
   - `mask` / multiple reference images: `mask` inpainting and
     `len(reference_images) > 1` are refused.
   - Output encoding: locked to metadata-stripped `PNG` (or the multi-image PNG
     bundle when `n > 1`).
2. **`img2img` effective denoise step derivation and `S < 2` refusal**:
   - For `txt2img` (`len(reference_images) == 0`),
     `effective_scheduler_steps = steps` and `effective_denoise_steps = steps`.
   - For `img2img` (`len(reference_images) == 1`), let
     `strength = float64(strength_milli_used) / 1000.0` (IEEE 754 binary64).
     First run `ensure_min_denoise_steps(steps, strength, max_steps)`:
     - if `int(steps * strength) >= 1`, keep `(eff_steps, eff_strength) =
       (steps, strength)`;
     - otherwise let `step_cap = max(steps, max_steps)`; if
       `int(step_cap * strength) >= 1`, set
       `eff_steps = max(steps, min(step_cap, ceil(1.0 / strength)))` (plus `1`
       when `int(eff_steps * strength) < 1` and `eff_steps < step_cap`), else
       `eff_steps = step_cap`; while `int(eff_steps * eff_strength) < 1` and
       `eff_strength < 1.0`, advance `eff_strength` to
       `min(1.0, max(nextafter(1.0 / float64(eff_steps), +inf), nextafter(eff_strength, +inf)))`.
     Then `get_timesteps` sets
     `init_timestep = min(int(eff_steps * eff_strength), eff_steps)`,
     `t_start = max(eff_steps - init_timestep, 0)`, and
     `effective_denoise_steps = eff_steps - t_start`.
   - **`CheckInput` refusal**: whenever `effective_denoise_steps < 2`, the order
     is refused at `CheckInput` / request construction with
     `effective_steps_too_few`.
   - **Step sampling**: Verifiers map the panel's two raw `u64` positions with
     `SampleFromRaw(positions, effective_denoise_steps)` (`half = floor(S / 2)`,
     `s0 = p0 mod half`, `s1 = half + p1 mod (S - half)` for
     `S = effective_denoise_steps`), never `requested_steps`.
   - Vectors: `testdata/v1/task/p1_effective_steps_v21.json`.
