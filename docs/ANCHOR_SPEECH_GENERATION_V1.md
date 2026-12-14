# Speech generation under the anchor audit (V1)

Status: additive contract, an addendum to
`docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md` (below "the base contract").
Nothing here is used until a network registers a speech profile; text, image
and video profiles, their tasks and their audits are unchanged.

A text-to-speech model is served and audited exactly as an image or video
model: the same runtime class, the same anchor commitment schema version 3,
the same order, receipt, whole-file delivery, opening and Verifier panel. This
page lists only what differs. Every rule of the base contract that this page
does not replace applies as written, reading "delivered file" for "PNG or
MP4".

What differs:

| | Image and video | Speech |
|---|---|---|
| Task type | `IMAGE_GENERATION` (5), `VIDEO_GENERATION` (7) | `SPEECH_GENERATION` (8) |
| Registry entry | `kind` `image` or `video`; specs by width, height, frames, steps | `kind` `speech`; specs by input length tier (section 2) |
| Order input | prompt, negative prompt, seed, guidance | by the entry's input form: phonemes, voice, seed; or text, language and the members of a Qwen3-TTS form (section 3) |
| Delivered file | PNG or MP4 | canonical WAV, media type `audio/wav` (section 5) |
| Leaf prefix and tree size | `IVC1`; fixed by the spec | `AUD1`; fixed by the file's sample count (section 5) |
| What a panel member recomputes | two sampled denoising steps and the decode | the whole order (section 7) |

`TASK_TYPE_AUDIO_GENERATION` (9) is reserved for music and sound generation
and is not accepted by any profile.

## 1. Gate and profile

The gate of base section 1 is unchanged: `runtime_class =
DIFFUSION_STEP_SAMPLE_V1`, one `WORKER_ANCHOR_OPENING` requirement of
`commitment_schema_version = 3` with a `registration_hash`, anchor-only tasks,
a panel audit whatever the network's `anchor_audit_mode`, plaintext orders.
The runtime class and the judgment identifier keep their names: on chain they
select "a checker-audited profile that delivers one file", and the registry
entry behind `registration_hash` selects what the checker recomputes.

Profile registration (base section 2) changes in one row:

| Field | Value |
|---|---|
| `task_types` | non-empty, strictly ascending, a subset of {`IMAGE_GENERATION` (5), `VIDEO_GENERATION` (7), `SPEECH_GENERATION` (8)} |

Off chain, a profile's registry entry has one `kind`, so a speech profile
declares `SPEECH_GENERATION` alone: the dispatch Builder dispatches no order
whose task type does not match the entry (section 4), whatever the profile
declares. For a speech profile:

- `tokenizer_hash` is the bundle hash of the model's vocabulary file (the file
  that maps input symbols to ids), by the text rule; 32 bytes, non-zero;
- `schema_hash` covers one JSON input component (the input of section 3) and
  one AUDIO/WAV output component;
- the manifest is `DiffusionModelProfileManifestV1` with
  `model_config_summary.modality = ["AUDIO"]`; `architecture` is free text.

A text profile must not declare `SPEECH_GENERATION`.

## 2. Registry entry

A speech entry lives in the same registry file and has the same model id rule
as every entry (base section 3). Three members are read outside the checker:

- `kind`: `"speech"`.
- `speech`: an object with
  - `input`: the input form of section 3: `"phonemes"`, `"qwen-custom"`,
    `"qwen-design"` or `"qwen-clone"`. Other forms are reserved;
  - `sample_rate`, `channels`: positive integers, those of the delivered WAV;
  - `chunk_samples`: a positive integer, the number of sample frames one PCM
    chunk leaf commits to (section 5);
  - `voices`: an array of distinct non-empty strings, the voices an order may
    name: non-empty for `phonemes` and `qwen-custom`, empty or absent for
    `qwen-design` and `qwen-clone`;
  - `alphabet` (`phonemes` only): a non-empty string; an order's `phonemes`
    may contain only code points that occur in it;
  - for the three `qwen-*` forms: `units`, `"weighted-v1"`; `languages`, a
    non-empty array of distinct non-empty strings, the languages an order may
    name; `instruct_max_units`, a positive integer, the longest `instruct` in
    units;
  - for `qwen-clone` in addition: `spk_emb_dim` (positive integer, values of
    the speaker embedding), `spk_emb_abs_max` (positive integer, the largest
    magnitude of a value), `codebook_size` (positive integer, every reference
    code is below it), `ref_frames` (`[min, max]`, 0 < min <= max, the
    reference length in frames of 16 codes) and `ref_text_max_units`
    (positive integer, the longest reference transcript in units).
- for the three `qwen-*` forms, the entry's `samples_per_frame` (a positive
  integer, the sample frames one model frame decodes to) and each spec's
  `max_frames` (a positive integer, the frame cap of the tier: generation
  stops there).
- `specs`: each spec has `max_units` (a positive integer, unique within the
  entry), `batch_cap` and, when it is open, `work_units` (W, a positive
  integer, unique within the entry). W is the batch-1 time on the registered
  GPU from generation to the written file for an input of `max_units` units,
  in units of 10 ms, rounded up. A spec without W is not open.

A speech entry has no `calls_per_step`, and its specs have no `width`,
`height`, `frames` or `steps`.

The length of an input in units, for `input = "phonemes"`, is the number of
Unicode code points of `phonemes`. For a `qwen-*` form it is the weighted
length of `text` (`units = "weighted-v1"`): the sum over its code points, with
no normalisation, of

| Weight | Code points |
|---|---|
| 3 | decimal digits U+0030..U+0039 and U+FF10..U+FF19; Han U+3400..U+4DBF, U+4E00..U+9FFF, U+F900..U+FAFF, U+20000..U+3FFFF |
| 2 | kana U+3040..U+30FF, U+31F0..U+31FF, U+FF66..U+FF9F; Hangul U+AC00..U+D7AF, U+1100..U+11FF, U+3130..U+318F |
| 1 | every other code point |

`instruct_max_units` and `ref_text_max_units` are in the same units.

## 3. Input

The input form is the `speech.input` of the entry whose model id is the
profile's `registration_hash`; every reader parses the input by that form.

### 3.1 Phonemes

The order input is one UTF-8 JSON object with exactly three members:

| Key | Type | Rule |
|---|---|---|
| `phonemes` | string | not empty. The order signer converts text to phonemes before signing; neither the Worker nor a panel member runs a phonemizer |
| `voice` | string | not empty |
| `seed` | string | as in the base contract: a decimal integer in [0, 2^63), digits only, no leading zero except `"0"`; the SDK draws it before signing when the user gives none |

`input_hash` is the SHA-256 of the exact input bytes. The input is parsed,
never re-encoded. It is refused for the first rule it breaks, in this order:

1. `invalid_utf8`: the bytes are not UTF-8.
2. `not_json`: not exactly one JSON value (RFC 8259).
3. `not_object`: the value is not an object.
4. `duplicate_key`: a member name appears twice, compared after escapes are
   decoded.
5. `unknown_key`: a member other than the three; then `missing_key`: one of
   the three is absent.
6. `wrong_type`: a member is not a string.
7. `invalid_utf8`: a string escape decodes to an unpaired surrogate.
8. `phonemes_empty`, then `voice_empty`, then `seed_format`, then
   `seed_range`.

These rules need no registry. The rules that need one are part of building
the request (section 4).

### 3.2 Qwen3-TTS text forms

The order input is one UTF-8 JSON object. Every member is a string except
`voice_prompt`, an object whose members are strings.

| Form | Required members | Optional |
|---|---|---|
| `qwen-custom` (CustomVoice) | `text`, `language`, `voice`, `seed` | `instruct` (a style instruction) |
| `qwen-design` (VoiceDesign) | `text`, `language`, `instruct` (the voice description), `seed` | |
| `qwen-clone` (Base, voice cloning) | `text`, `language`, `voice_prompt`, `seed` | |

`seed` is as in section 3.1. `voice_prompt` is the voice profile the signer
computed from a reference recording before signing; the Worker and the panel
read it as signed and run no resampler, spectrogram or audio encoder. It is
exactly `{"mode": "icl", "spk_emb", "ref_codes", "ref_text"}` or
`{"mode": "xvec", "spk_emb"}`:

- `spk_emb`: canonical standard base64 (RFC 4648 section 4: alphabet
  `A-Z a-z 0-9 + /`, `=` padding, no whitespace, unused bits zero) of the
  speaker embedding, little-endian bf16 values;
- `ref_codes` (`icl`): canonical standard base64 of the reference codes,
  little-endian u16, frame-major: code `c` of frame `t` at index `16 t + c`;
- `ref_text` (`icl`): what the reference recording says.

The input is refused for the first rule it breaks, in this order:

1. `invalid_utf8`, `not_json`, `not_object` as in section 3.1.
2. `duplicate_key`: a member name appears twice in any object, at any depth.
3. `unknown_key`, then `missing_key`, for the members of the form.
4. `wrong_type`: a member other than `voice_prompt` is not a string, or
   `voice_prompt` is not an object.
5. `voice_prompt_malformed`: a member of `voice_prompt` is not a string.
6. `invalid_utf8`: an escape in any string, a `voice_prompt` member name
   included, decodes to an unpaired surrogate.
7. `text_empty`, then `voice_empty`, then `instruct_empty` (for the members
   present), then `seed_format`, then `seed_range`. An empty `language` is
   not an input rule; it is refused as not registered (section 4).
8. `control_character`: `text`, `instruct` or `voice_prompt.ref_text`
   contains U+0000..U+001F other than tab, line feed and carriage return, or
   U+007F.
9. `reserved_sequence`: one of those three contains `<|` or `|>` (the model's
   prompt template marks its control tokens with them).
10. `voice_prompt_malformed`: `mode` is neither `icl` nor `xvec`, or the
    members are not exactly those of the mode.
11. `ref_text_empty`: `icl` with an empty `ref_text`.
12. `spk_emb_encoding`: `spk_emb` is not canonical base64 of a non-empty,
    even number of bytes.
13. `spk_emb_not_finite`: a value of `spk_emb` is NaN or infinite.
14. `ref_codes_encoding` (`icl`): `ref_codes` is not canonical base64 of a
    non-empty multiple of 32 bytes.

A clone input carries a voice profile from which anyone holding the input can
reproduce the voice: the reference codes decode to speech close to the
recording with the public codec, and the embedding drives the public Base
model. The order input reaches the dispatch Builder, the Worker and, for an
audited task, the panel. Each of them must delete a clone input when its
retention for the task ends (base contract sections 6 and 7) and must not use
it otherwise. The chain cannot enforce this; admission terms do.

## 4. Order and full checker request

The order is that of base section 4.1 with `task_type = SPEECH_GENERATION`;
the generation params canonical JSON writes it as `"SPEECH_GENERATION"`.
`max_output_tokens` is W of the chosen spec, and price, budget, timeout and
liability follow W as in the base contract.

The SDK, the Builders, the Worker and every panel member build the request by
the same rule:

| Request member | Source |
|---|---|
| `model` | the name of the registry entry whose model id is the profile's `registration_hash` |
| `max_units` | the `max_units` of the spec of that entry whose `work_units` equals the order's W |
| `request_id` | the 64 lowercase hex characters of `task_id`, without `0x` |
| `phonemes`, `voice` | the input (`phonemes` form) |
| `text`, `language`, and `voice`, `instruct`, `voice_prompt` when the input has them | the input, as decoded (`qwen-*` forms); `voice_prompt` with its strings as signed |
| `seed` | the input's decimal string, as a JSON integer |

A task has no request for the first of these that holds, in this order:

1. `work_units_not_registered`: W names no open spec of the entry.
2. `spec_does_not_match_task_type`: the task type is `SPEECH_GENERATION` and
   the entry's `kind` is not `speech`, or the task type is `IMAGE_GENERATION`
   or `VIDEO_GENERATION` and the entry's `kind` is `speech`.
3. For `phonemes`: `voice_not_registered`, `voice` is not one of
   `speech.voices`; then `phoneme_not_in_alphabet`, `phonemes` contains a
   code point that does not occur in `speech.alphabet`.
   For a `qwen-*` form: `language_not_registered`, `language` is not one of
   `speech.languages`; `voice_not_registered` (`qwen-custom`), `voice` is not
   one of `speech.voices`; `instruct_too_long`, `instruct` is longer than
   `instruct_max_units`; then for `qwen-clone`, in order: `spk_emb_dim`, the
   embedding does not have `spk_emb_dim` values; `spk_emb_out_of_range`, a
   value has a magnitude above `spk_emb_abs_max`; and for `icl`
   `ref_text_too_long` (longer than `ref_text_max_units`),
   `ref_frames_out_of_range` (frames outside `ref_frames`),
   `ref_codes_out_of_range` (a code not below `codebook_size`).
4. `length_not_in_spec`: the input's length in units is greater than the
   spec's `max_units`, or another open spec of the entry has a smaller
   `max_units` that is still at least the length. An order therefore always
   names the smallest open spec that fits its input.

The input rules of section 3 come first: a reader parses the input by the
entry's form before it looks at W.

The dispatch Builder dispatches an order only when it has a request, the
input is valid (section 3) and the timeout found for W covers generation,
upload, check and inclusion, as in the base contract. A Worker that receives
an order with no request rejects it with `INVALID_TICKET`; as in the base
contract it reads the input before it accepts (offer-stage read) and refuses
an input whose request it cannot build, by its own rules or its checker's,
with `INVALID_TICKET` as well. A voice profile (about 11 KB) and the longest
text fit in any accept window.

As in the base contract the request is never hashed, so its JSON form is
free; the vectors write it in checker canonical JSON.

## 5. Receipt and delivery

The receipt and the upload are those of base section 4.4, with `media_type`
`audio/wav` for `SPEECH_GENERATION`. `generated_token_count` is the order's W.

Under the V1 protocol (`VerificationParamsV1.v1_protocol_enabled`) the
receipt of a `SPEECH_GENERATION` or `SPEECH_TRANSCRIPTION` task instead states
the audio duration in milliseconds in `generated_token_count` (the delivered
audio for generation, the input audio for transcription), the unit of the Task
Builder billing check (`attested_billing_units`, unit kind 2). The chain
requires it to be in `[1, speech_max_billing_duration_ms]` (VerificationParamsV1
tag 127) and no longer compares it with `max_output_tokens`. Price, budget and
timeout still follow W: a task settled at its full receipt duration is paid W
units, and one settled at a smaller duration (the minimum of the receipt and the
Task Builder or audit figure) is paid `floor(W x settled_ms / receipt_ms)`
units. With the V1 protocol off nothing in this section changes.

The delivered file is a canonical WAV: a 44-byte header followed by the
samples, 16-bit signed little-endian PCM, interleaved, nothing else. With
`C = speech.channels`, `R = speech.sample_rate`, `S` the number of sample
frames and `D = S x C x 2`:

```
"RIFF" || u32_le(36 + D) || "WAVE"
"fmt " || u32_le(16) || u16_le(1) || u16_le(C) || u32_le(R) || u32_le(R x C x 2) || u16_le(C x 2) || u16_le(16)
"data" || u32_le(D) || D bytes of samples
```

The file's bytes are therefore fixed by its samples. A Task Builder, before
it answers the upload, checks in addition to base section 4.4:

1. the file is at least 45 bytes, `D = length - 44` is a positive multiple of
   `C x 2` not above 2^32 - 37, and the first 44 bytes are exactly the header
   above for the entry's `C` and `R` and this `D`;
2. for a `qwen-*` entry, the sample count S is a multiple of
   `samples_per_frame` and `S / samples_per_frame` is at most the `max_frames`
   of the order's spec;
3. `output_file_path` links the file to the receipt's anchor root in the tree
   below.

The file leaf and its path:

```
file_leaf  = SHA-256(0x00 || "AUD1" || 0x04 || u32_be(len(request_id)) || request_id
                     || u32_be(0) || SHA-256(file))
chunks     = ceil(S / chunk_samples)
n          = chunks + 2                 leaves in the tree
m          = chunks + 1                 index of the file leaf, the last leaf
node       = SHA-256(0x01 || left || right)
```

The tree is the RFC 6962 Merkle tree over the n leaves and `output_file_path`
the RFC 6962 audit path of leaf m, verified as in the base contract. Leaf 0
is the checker's head leaf and leaves 1..chunks commit to the PCM of each
chunk; their content is the checker's business. `request_id` is the one of
section 4.

`FetchTaskData(OUTPUT)` returns the WAV bytes. A user who wants a compressed
format converts the file after checking its SHA-256 against the accepted
`output_hash`; no other format enters the audit.

## 6. Sampling and opening

Sampling and the opening are those of base sections 5 and 6, unchanged: the
chain records the two raw values of `SHA-256("IVC-SAMPLE-1" || sample_beacon
|| request_id)` for a selected task, and the Worker's `MsgSubmitAnchorOpening`
carries them as `positions`. A speech checker recomputes the whole order, so
it maps the two values to nothing and reads neither; they remain in the
messages so that the chain treats every version-3 audit alike.

The opening file of a speech order holds every leaf of the tree and is small.
`max_encoded_size_bytes` of the profile is at least the largest opening file
of the registered specs.

## 7. Panel votes

The panel, the checks' order and the verdict table are those of base section
7. A member checks:

1. input: as in the base contract (UNAVAILABLE).
2. request (section 4): none can be built, or the checker refuses it:
   abstain, REQUEST_INVALID.
3. opening file: as in the base contract (UNAVAILABLE).
4. opening: does not parse, does not rebuild the anchor root, or its structure
   does not match the registry or the input: REJECT. Every value read from
   the opening is range-checked on the CPU before any GPU work.
5. the whole order, generated again from the input: REJECT if the PCM of any
   chunk differs from its committed hash.
6. the WAV the member writes from its own PCM against the file hash the
   opening commits: REJECT if they differ.
7. the receipt's `output_hash` against the file hash the opening commits:
   REJECT if they differ.
8. delivered file: no Task Builder serves one matching `output_hash`:
   abstain, GATEWAY_FILE.

Otherwise PASS. The file's bytes are fixed by its samples, so ENCODING_ENV
does not arise for a speech order.

Position verdicts carry no step: a PASS reveal marks both recorded positions
PASS, and a REJECT reveal marks both NO_VERDICT. UNAVAILABLE and an abstention
carry none, as in the base contract.

## 8. Vectors

`testdata/v1/task/anchor_speech_qwen3tts_v1.json` (generated by the checker
from its own rules): the `qwen-*` forms of sections 2 to 5: a registry with one
entry per form and a phonemes entry, input cases (valid, and one per rule of
section 3.2), request cases (one per refusal of section 4), weighted length
cases, frame-capped file cases and one head leaf payload.

`testdata/v1/task/anchor_speech_v1.json`: a registry with one speech entry
and one image entry and their model ids; input cases (valid, and one per
rejection of section 3); full checker requests and one case per refusal of
section 4; canonical WAV headers; file audit paths for one and for several
chunks; and the generation params of a speech order.
