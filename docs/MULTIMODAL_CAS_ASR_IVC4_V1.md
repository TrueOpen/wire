# Multimodal MediaCAS (`TVP2` / `CASAuthV2`), `ASR1`, `IVC4`, and ADR-0047 V2 Primitives (V1)

Status: authoritative cross-repository wire specification for Go (`wire`, `node`, `nexus`, `cortex`), TypeScript (`trueopen-sdk`, `api`), and Python (`imgvid-check`). Byte-exact golden vectors for every primitive defined here live in `dispatch/testdata/multimodal_adr0047_vectors_v1.json` and are verified by `TestCrossLanguageGoldenVectorsV1`.

---

## 1. `TVP2` Asymmetric MediaCAS Envelope (`alg=0x01` & `alg=0x02`)

Private MediaCAS objects (`kind` in `{"voice", "lora", "audio-in"}`) are addressed by the 32-byte SHA-256 of their canonical **plaintext** bytes (`plain_sha256`, formatted in URLs and headers as 64 lowercase ASCII hex digits without `0x`). On participant download, the MediaCAS store encapsulates the plaintext specifically for the authenticated task participant's 33-byte compressed `secp256k1` public key (`recip_pub33`) using a fresh one-time ephemeral `secp256k1` keypair `(sk_eph, ephem_pub33)` and random 12-byte base nonce (`baseNonce12`). No cluster-wide symmetric key is ever shared with Workers or Verifiers.

### 1.1 Constants (`wire/dispatch`)

| Constant | Value |
|---|---|
| `TVP2EnvelopeMagic` | `"TVP2"` (`0x54 0x56 0x50 0x32`, 4 bytes) |
| `TVP2AlgECDHSecp256k1AES256GCM` | `0x01` (single-shot AES-256-GCM) |
| `TVP2AlgECDHSecp256k1ChunkedAES256GCM` | `0x02` (streaming chunked AES-256-GCM) |
| `TVP2SaltPrefix` | `"TRUEOPEN_CAS_TVP2_SALT_V1"` |
| `TVP2KeyInfoPrefix` | `"TRUEOPEN_CAS_TVP2_KEY_V1:"` |
| `TVP2AADPrefix` | `"TRUEOPEN_CAS_V2:"` |
| `TVP2DefaultChunkBytes` | `4_194_304` (4 MiB) |
| `TVP2MaxChunkBytes` | `16_777_216` (16 MiB hard frame ceiling) |

### 1.2 ECDH, HKDF-SHA256 Key Derivation, and Base AAD

Let `norm_kind = lower(trim(kind))` and `sha_hex = lower_hex(plain_sha256)` (64 ASCII bytes):

1. **ECDH shared secret (`shared_x32`)**: compute `S = sk_eph * recip_pub33` on `secp256k1` (rejecting invalid points and the point at infinity). `shared_x32` is the 32-byte big-endian affine `X` coordinate of `S` (`S.SerializeCompressed()[1:33]`).
2. **HKDF salt (32 bytes)**:
   ```text
   salt = SHA-256("TRUEOPEN_CAS_TVP2_SALT_V1" || ephem_pub33 || recip_pub33)
   ```
3. **HKDF-SHA256 AES-256 key (32 bytes, RFC 5869)**:
   ```text
   info     = "TRUEOPEN_CAS_TVP2_KEY_V1:" || norm_kind || ":" || sha_hex
   prk      = HMAC-SHA256(key=salt, msg=shared_x32)
   aead_key = HKDF-Expand-SHA256(prk, info, 32)   // HMAC-SHA256(prk, info || 0x01)
   ```
4. **Base Associated Data (`baseAAD`)**:
   ```text
   baseAAD  = "TRUEOPEN_CAS_V2:" || norm_kind || ":" || sha_hex || ephem_pub33 || recip_pub33
   ```
   Note that `ephem_pub33` and `recip_pub33` are appended to `baseAAD` as raw 33-byte compressed public keys (`66` binary bytes total after `sha_hex`).

### 1.3 `alg = 0x01`: Single-Shot Envelope

Used for compact objects (e.g., `voice` prompts and small `audio-in` objects):

```text
"TVP2" (4B) || 0x01 (1B) || ephem_pub33 (33B) || nonce12 (12B) || aes256gcm_ciphertext || gcm_tag16 (16B)
```

- Fixed header size: `50` bytes.
- AEAD nonce: `nonce12` (`12` bytes).
- AEAD AAD: `baseAAD`.
- Recipient MUST verify both the 16-byte AES-256-GCM authentication tag and `SHA-256(plaintext) == plain_sha256` before releasing any plaintext bytes.

### 1.4 `alg = 0x02`: 4 MiB Chunked Streaming Envelope

Used for large objects (such as up to 384 MiB `lora` weights and multi-minute WAV `audio-in` files) so neither `nexus` nor `cortex` holds multiple full-file copies in RAM:

```text
Header (50B)  : "TVP2" (4B) || 0x02 (1B) || ephem_pub33 (33B) || baseNonce12 (12B)
Chunk 0..K    : u32_be(plain_chunk_len) (4B) || u8(is_final) (1B)
                || aes256gcm_chunk_ciphertext (plain_chunk_len B) || gcm_tag16 (16B)
```

Per-chunk rules (`chunkIdx = 0, 1, ..., K` as unsigned 64-bit counter, `isFinal` in `{0x00, 0x01}`):

1. **Chunk sizing**: `plain_chunk_len <= TVP2DefaultChunkBytes` (`4 MiB`) by default and MUST NOT exceed `TVP2MaxChunkBytes` (`16 MiB`). Every non-final chunk (`is_final == 0x00`) MUST have `plain_chunk_len >= 1`. Only the terminal chunk (`is_final == 0x01`) may carry `plain_chunk_len == 0` (when the entire object is 0 bytes).
2. **Per-chunk 12-byte nonce** (`baseNonce12 XOR (uint64_be(chunkIdx) || uint8(isFinal))` right-aligned into the 9 low-order bytes `[3..11]` of the 12-byte GCM IV):
   ```text
   chunkNonce[0..2]  = baseNonce12[0..2]
   chunkNonce[3..10] = baseNonce12[3..10] XOR uint64_be(chunkIdx)
   chunkNonce[11]    = baseNonce12[11]    XOR uint8(isFinal)
   ```
3. **Per-chunk AAD**:
   ```text
   chunkAAD = baseAAD || uint64_be(chunkIdx) || uint8(isFinal)
   ```
4. **Truncation & trailing-byte protection**: the stream MUST contain exactly one frame with `is_final == 0x01` as its last frame, followed immediately by `EOF`. Early `EOF` before `is_final == 0x01`, any trailing byte after `is_final == 0x01`, any GCM tag failure, or final `SHA-256(concatenated_plaintext) != plain_sha256` MUST fail decryption.
5. **HTTP transport note**: `TVP2` responses generate fresh ephemeral keys per download and therefore MUST NOT advertise static plaintext `ETag` byte-range (`Accept-Ranges: bytes`) resumption across distinct envelopes.

---

## 2. MediaCAS Participant Authentication (`CASAuthV1` & `CASAuthV2`)

### 2.1 HTTP Request Headers

| Header | Constant | Format |
|---|---|---|
| `X-TrueOpen-Cas-Auth-Version` | `HeaderCASAuthVersion` | `"2"` (`CASAuthVersionV2`) for V2; omitted or `"1"` for V1 |
| `X-TrueOpen-Cas-Pubkey` | `HeaderCASPubKey` | 66 lowercase hex chars (33-byte compressed `secp256k1` signer & `TVP2` recipient key) |
| `X-TrueOpen-Cas-Task-Id` | `HeaderCASTaskID` | 64 lowercase hex chars (32-byte `task_id`) |
| `X-TrueOpen-Cas-Role` | `HeaderCASRole` | `"winner_worker"` (`CASRoleWinnerWorker`) or `"panel_verifier"` (`CASRolePanelVerifier`) |
| `X-TrueOpen-Cas-Timestamp` | `HeaderCASTimestamp` | Decimal Unix timestamp in seconds (`unixSec`) |
| `X-TrueOpen-Cas-Signature` | `HeaderCASSignature` | 128 lowercase hex chars (64-byte compact `R \|\| S` low-S `secp256k1` ECDSA signature) |

### 2.2 Timestamp Skew Bounds

`ValidateCASAuthTimestamp(unixSec, nowUnixSec, maxSkewSec)` enforces:

- `0 < unixSec <= math.MaxInt64` and `0 < nowUnixSec <= math.MaxInt64`.
- Default allowed clock skew: `DefaultCASAuthMaxSkewSec = 300` seconds (`±5` minutes).
- Hard ceiling: `MaxCASAuthMaxSkewSec = 900` seconds (`±15` minutes).
- `|unixSec - nowUnixSec| <= effectiveMaxSkewSec`.

### 2.3 `CASAuthV1` Preimage (`TRUEOPEN_CAS_AUTH_V1`)

Retained for backward compatibility during coordinated upgrades:

```text
CASParticipantAuthDigest = HashFields(
    "TRUEOPEN_CAS_AUTH_V1",
    utf8(lower(trim(kind))),
    objectPlainSHA256[32],
    taskID[32],
    utf8(trim(role)),
    uint64_be(unixSec),
)
```

where `HashFields(domain, f_1, ..., f_k) = SHA-256(u64_be(len(domain)) || domain || u64_be(len(f_1)) || f_1 || ...)`.

### 2.4 `CASAuthV2` Preimage (`TRUEOPEN_CAS_AUTH_V2`)

Closes cross-chain, cross-Builder, cross-endpoint, and recipient-substitution replay (`NX-S5`):

```text
CASParticipantAuthV2Digest = HashFields(
    "TRUEOPEN_CAS_AUTH_V2",
    utf8(trim(chainID)),
    utf8(lower(trim(targetHost))),
    utf8(upper(trim(method))),
    utf8(trim(path)),
    utf8(kind),
    objectPlainSHA256[32],
    taskID[32],
    utf8(role),
    recipientCompressedPub[33],
    uint64_be(unixSec),
)
```

`SignCASParticipantAuthV2` and `VerifyCASParticipantAuthV2At` enforce:

1. Non-empty trimmed `chainID`, `targetHost`, `method` (e.g. `"GET"`), `path` (e.g. `"/v1/cas/voice/<sha256>"`), and `kind`.
2. `role` in `{"winner_worker", "panel_verifier"}`.
3. `recipientCompressedPub` is a valid 33-byte compressed `secp256k1` public key (`0x02` or `0x03` prefix) **byte-identical** to the signer's compressed public key, binding the `TVP2` recipient key directly into the request signature.
4. Timestamp within `DefaultCASAuthMaxSkewSec = 300` seconds (clamped to `<= MaxCASAuthMaxSkewSec = 900`).

---

## 3. `IVC4`, `ASR1`, and Multimodal CAS Order Input Contracts

### 3.1 Common RFC 6962 Multimodal Tree Structure

All version-3 checker-audited multimodal tracks (`IVC1`, `AUD1`, `IVC4`, `ASR1`) use the RFC 6962 binary Merkle tree (splitting `n` leaves at `k = 2^floor(log2(n - 1))`, verified via RFC 9162 §2.1.3.2):

```text
leaf = SHA-256(0x00 || tag4 (4 ASCII B) || leaf_type (1B)
               || u32_be(len(request_id)) || request_id_utf8
               || u32_be(index) || payload_32)
node = SHA-256(0x01 || left_32 || right_32)
```

`request_id` is the 64 lowercase ASCII hex digits of `task_id` (without `0x`).

### 3.2 `IVC4` Distilled Video Track (`0x00 || "IVC4"`)

For registry entries with `profile = "ivc4"` (`TrackIVC4DistilledVideo`):

- **5-byte leaf prefix**: `0x00 || "IVC4"` (`00 49 56 43 34`).
- **Leaf types**:
  - `DEN = 0x01` (`steps * calls_per_step` denoiser call leaves)
  - `ZLAT = 0x02` (`1` terminal latent tensor leaf, `index = 0`)
  - `CHUNK_FRAMES = 0x03` (`num_chunks` temporal VAE decode chunk leaves, `index = 0 .. num_chunks - 1`)
  - `FILE = 0x04` (`1` delivered MP4 file leaf at the final index `n - 1`, `index = 0`, `payload = SHA-256(file_bytes)`)
- **Chunk & leaf count formulas** (`steps >= 2`, `calls_per_step >= 1`, `frames >= 1`, `(frames - 1) % 4 == 0`; `b_lat` from registry entry defaulting to `DefaultIVC4BLat = 2`, `b_lat == 0` normalized to `2`):
  ```text
  T_lat      = 1 + (frames - 1) / 4
  first_lat  = min(T_lat, 1 + b_lat)
  rem        = T_lat - first_lat
  num_chunks = 1 + (rem > 0 ? ceil(rem / b_lat) : 0)
  n          = steps * calls_per_step + 1 + num_chunks + 1
  file_idx   = n - 1
  ```

### 3.3 `ASR1` Speech Transcription Track (`0x00 || "ASR1"`)

For `TaskType.TASK_TYPE_SPEECH_TRANSCRIPTION` (`10`, track `SPEECH_TRANSCRIBE_V1`):

- **5-byte leaf prefix**: `0x00 || "ASR1"` (`00 41 53 52 31`).
- **Leaf types & layout** (`chunks >= 1`):
  - Leaf `0`: `HEAD` (`leaf_type = 0x01`, `index = 0`)
  - Leaves `1 .. chunks`: `CHUNK` (`leaf_type = 0x02`, `index = 0 .. chunks - 1`)
  - Leaf `m = chunks + 1`: `FILE` (`leaf_type = 0x04`, `index = 0`, `payload = SHA-256(transcript_json_bytes)`)
  - Total leaf count: `n = chunks + 2`.
- **Canonical 6-key `.transcript.json` delivered file contract**:
  - Strict UTF-8 single RFC 8259 JSON object with no duplicate keys and **exact 6 members**:
    1. `audio_sha256`: 64 lowercase hex digits matching the order input's `audio_sha256`
    2. `language`: non-empty string
    3. `model`: string matching the registered model entry
    4. `segments`: non-empty JSON array of segment objects (`len(segments) == chunks`)
    5. `task`: `"transcribe"` or `"translate"`
    6. `text`: full transcript UTF-8 string

### 3.4 `voice_prompt_sha256` and `audio_sha256` Order Input Contracts

1. **Private Voice Clone (`qwen-clone` MediaCAS reference input)**:
   - Instead of embedding biometric speaker embeddings (`spk_emb`) and reference audio codes (`ref_codes`) in plaintext order input bytes, the order input JSON binds `"voice_prompt_sha256"` (64 lowercase hex digits, no `0x`, committing the SHA-256 of the canonical `voice_prompt` JSON object stored under MediaCAS kind `"voice"`) alongside `"text"`, `"language"`, and `"seed"`.
   - Before dispatch, the ingress Builder verifies that the `"voice"` object exists in MediaCAS, passed `CheckVoicePrompt` against the profile's registry entry, and is owned by the order's authenticated account/address.
2. **Speech Transcription (`TASK_TYPE_SPEECH_TRANSCRIPTION` MediaCAS input)**:
   - Order input JSON binds `"audio_sha256"` (64 lowercase hex digits committing the SHA-256 of the canonical input audio stored under MediaCAS kind `"audio-in"`), `"task"` (`"transcribe"` or `"translate"`), `"language"`, and `"seed"`.
   - The order's work units `W` (`max_output_tokens`) MUST select the smallest open spec of the `ASR1` registry entry whose `max_chunks` covers the audio's verified chunk count.

---

## 4. ADR-0047 V2 Cryptographic Primitives & Validation Guards

### 4.1 `KC-AEAD V2` (`EncryptSegmentOpeningKCAEAD` / `DecryptSegmentOpeningKCAEAD`)

Binds `segmentDigest` (32 bytes) into key, nonce, and associated data under V2 domain tags (`R2-NW-02`, `W-6`, `S-7`):

```text
KC_tag   = BLAKE3_keyed(key=CEK[32], msg="TRUEOPEN_KC_V1" || SHA-256(ciphertext))
aead_key = HKDF-SHA256(ikm=CEK[32], salt=nil, info="TRUEOPEN_KC_AEAD_KEY_V2"   || segmentDigest[32], len=32)
nonce12  = HKDF-SHA256(ikm=CEK[32], salt=nil, info="TRUEOPEN_KC_AEAD_NONCE_V2" || segmentDigest[32], len=12)
ad       = "TRUEOPEN_KC_AEAD_AD_V1" || segmentDigest[32]
ciphertext_with_tag = ChaCha20-Poly1305.Seal(key=aead_key, nonce=nonce12, plaintext=plaintext, ad=ad)
```

### 4.2 `DLEQ Fault V2` (`ProveDLEQDecryptionFault` / `VerifyDLEQDecryptionFault`)

96-byte non-interactive Chaum-Pedersen zero-knowledge decryption-fault proof (`R2-NW-02`, `S-10`, `W-7`):

- **96-byte wire layout**:
  - `[0..31]`: `S_i.X` (32-byte big-endian field element of `S_i = sk_i * R_i`)
  - `[32]`: bit 7 = `S_i.Y` odd parity (`1` if odd, `0` if even); bits `6..0` = `chal[0]`
  - `[33..63]`: `chal[1..31]`
  - `[64..95]`: `z = (k + c * sk_i) mod n` (32-byte big-endian non-zero scalar)
- **255-bit Fiat-Shamir challenge (`DomainDLEQProofV2 = "TRUEOPEN_DLEQ_FAULT_V2"`)**:
  ```text
  d = HashFields(
      "TRUEOPEN_DLEQ_FAULT_V2",
      G_compressed[33],
      segmentDigest[32],
      [uint8(partyIdx)],
      recipientPub_compressed[33],
      ephPub_compressed[33],
      sharedPt_compressed[33],
      A1_compressed[33],
      A2_compressed[33],
  )
  chal = d with bit 7 of d[0] cleared (d[0] &= 0x7f)
  ```
- **Mandatory integrity & non-framing checks**:
  1. `VerifyDLEQDecryptionFault` MUST recompute `SHA-256(env.Ciphertext) == env.CiphertextSHA256` up front (`W-7`) so caller-corrupted ciphertext bytes can never frame an honest Worker.
  2. After verifying `A1 = z*G - c*PK_i` and `A2 = z*R_i - c*S_i`, the verifier unwraps `candidateCEK` from `S_i` and confirms `ValidateCandidateCEK` **fails** (`ErrNoDecryptionFault` if valid).

### 4.3 `DrawJointFiveParty` & `DrawJointFivePartyDistinctOperators` (`W-6`)

1. Requires non-empty `chainID` and non-zero `beaconHPlus2`.
2. Filters `workerSlot` (and `workerOperator`) out of both `proverPool` and `verifierPool`.
3. Draws `{P1, P2}` without replacement from `proverPool` using `proverSeed = HashFields("TRUEOPEN_JOINT_FIVE_PARTY_DRAW_V1", utf8(chainID), "PROVERS", beaconHPlus2[32], segmentDigest[32])`.
4. **Disjointness invariant**: removes drawn `{P1, P2}` slots (and their operator addresses in `DrawJointFivePartyDistinctOperators`) from `verifierPool`, requires `>= 3` remaining verifiers, and draws `{V1, V2, V3}` without replacement using `panelSeed = HashFields("TRUEOPEN_JOINT_FIVE_PARTY_DRAW_V1", utf8(chainID), "PANEL", beaconHPlus2[32], segmentDigest[32])`.

### 4.4 `DeriveEpochAuditSeed` & `DrawVerifiedEpochStratifiedWorkOffsets` (`W-3`)

- `DeriveEpochAuditSeed(chainID, epoch, voucherCommitHeight, beaconHeight, rawBeacon, epochMSTRootHash, verified)` enforces non-empty `chainID`, `verified == true`, non-zero `rawBeacon`, `voucherCommitHeight > 0`, and `beaconHeight >= voucherCommitHeight + 2` (`MinAuditBeaconLeadBlocks`), returning:
  ```text
  HashFields(
      "TRUEOPEN_EPOCH_AUDIT_SEED_V1",
      utf8(chainID),
      uint64_be(epoch),
      uint64_be(voucherCommitHeight),
      uint64_be(beaconHeight),
      epochMSTRootHash[32],
      rawBeacon[32],
  )
  ```
- `DrawVerifiedEpochStratifiedWorkOffsets` enforces the same `H+2` height and beacon checks internally (`epoch = 0`, `verified = true`), performs an unbiased rejection roll in `[0, 10000)` under `DomainStratifiedAuditDrawV1` (`"TRIGGER"`), and draws `sampleCount` unbiased work-token offsets in `[0, totalWorkTokens)` (`"OFFSET"`).

### 4.5 `MST2D` Zero-Work Paid-Leaf, Committed Leaf Count, and Rate-Cap Guards (`W-2`, `S-15`)

1. **Zero-work paid-leaf rejection (`ErrMSTZeroWorkPaidLeaf`)**: any leaf, sibling, internal node, or root with `FeeMicro > 0 && AuditWorkTokens == 0` is rejected across `BuildMST2D`, `ProveMST2D`, `SelectMST2DByWorkOffset`, and `VerifyMST2DProof`. Zero-fee zero-work `(0, 0)` padding leaves remain valid.
2. **Unit-price rate cap (`ValidateMST2DLeafRateCap` / `ErrMSTLeafExceedsUnitPriceCap`)**: enforces 128-bit overflow-safe `leaf.FeeMicro <= maxUnitPriceMicroPerWorkToken * leaf.AuditWorkTokens` via `bits.Mul64`, blocking fee-stuffing into `work = 1` leaves.
3. **Committed leaf count (`VerifyMST2DCommittedProof`)**: binds proof verification to an externally signed/anchored `committedLeafCount`, eliminating odd-node promotion tree-shape ambiguity.
4. **Verification deadline scaling (`ComputeScaledVerifyDeadlineBlocks` / `ComputeScaledVerifyDeadlineBlocksChecked`, `W-8`)**: computes `max(baseBlocks, ceil(35 * baseBlocks * workUnits / (10 * baselineWorkUnits)))` using arbitrary-precision `big.Int` capped at `MaxScaledVerifyDeadlineBlocks = 17_280`; `ComputeScaledVerifyDeadlineBlocks` normalizes `baseBlocks == 0` to `1` for consensus compatibility with `df59314`, whereas `ComputeScaledVerifyDeadlineBlocksChecked` rejects `baseBlocks == 0` with `ErrInvalidVerifyDeadlineWindow`.
