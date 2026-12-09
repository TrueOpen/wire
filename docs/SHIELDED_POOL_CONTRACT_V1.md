# Shielded Pool Wire Contract V1

This document specifies the cross-language cryptographic encoding, Poseidon
instantiation, two-stage note commitment and unique-nullifier scheme, depth-32
Merkle tree rules, circuit public input ordering, and `H_FIELDS_V1` proof
binding domains for `shield.v1` and `nexus.v1.ShieldRelayService`.

## 1. Curve, Field Elements, Poseidon Instantiation, and Proof Encoding

- **Curve & Proof System**: Groth16 over BN254 (`SHIELD_PROOF_SYSTEM_V1_GROTH16_BN254`).
- **Scalar Field Modulus (`r`)**:
  `21888242871839275222246405745257275088548364400416034343698204186575808495617`
  (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`).
- **Canonical Field Element Encoding**: Every BN254 `Fr` value carried on the wire
  (`note_secret_commitment`, `note_commitment`, `merkle_root`, `nullifier`,
  `change_commitment`, `refund_owner_binding`, `output_commitments`) is encoded as
  32 big-endian bytes representing an integer strictly less than `r`. Any value
  `>= r` or length `!= 32` MUST be rejected prior to proof decompression or pairing.
- **253-Bit Hash-to-Field Truncation (`bytes32_to_fr_253`)**: To project a 32-byte
  SHA-256 `H_FIELDS_V1` digest into BN254 `Fr` without modular bias or overflow,
  clear the top 3 bits of byte 0: `out[0] = digest[0] & 0x1f`, leaving bytes `1..31`
  unchanged. Because `2^253 < r`, the result is always canonical in `[0, 2^253 - 1]`.
- **Poseidon Instantiation**: Circomlib-compatible Poseidon over BN254 `Fr`
  (matching `circomlibjs` and `github.com/iden3/go-iden3-crypto/poseidon`):
  - State width `t = n_inputs + 1` with initial capacity element `0`.
  - S-box `x^5`, `R_F = 8` full rounds (4 before, 4 after), partial rounds
    `R_P = [56, 57, 56, 60]` for `n_inputs = 1, 2, 3, 4` respectively, using the
    standard Grain-LFSR-derived circomlib round constants and MDS matrices.
  - Conformance vectors (`testdata/v1/shield/shield_pool_v1.json`) pin exact
    outputs for `pk`, `nk`, `note_secret`, `owner_binding`, `note_commitment`,
    `nullifier`, `zero[1]`, `zero[32]`, and post-insert roots.
- **Groth16 Proof Encoding (128 bytes)**:
  `A (32B compressed G1) || B (64B compressed G2) || C (32B compressed G1)` using
  canonical gnark-crypto compressed point encoding (top two bits in `{0b10, 0b11}`,
  coordinates strictly below base field modulus, on curve, prime-order subgroup,
  non-infinity). Trailing or missing bytes MUST be rejected.
  Because Groth16 proofs can be rerandomized for the same statement, raw `proof`
  bytes MUST NEVER be used as a deduplication or replay key; replay prevention
  relies exclusively on the pool-wide spent nullifier set.
- **Verifying Key Encoding**:
  `Alpha (64B raw G1) || Beta (128B raw G2) || Gamma (128B raw G2) || Delta (128B raw G2) || u32_be(len(IC)) || IC[0] || ... || IC[len(IC)-1]`
  (each `IC[i]` is 64B raw G1; exact length `452 + 64 * len(IC)` bytes, no trailing
  bytes). Every point must be canonical, on curve, in the prime-order subgroup, and
  non-infinity. Admission and circuit registration MUST enforce
  `len(IC) == public_input_count + 1`.
- **Circuit Artifacts & Verifying Key Governance**: Compiled circuits, pinned
  setup/verifying-key hashes, and real Groth16 positive/negative proof vectors are
  installed together with the circuit-freeze release before any verifying key is
  activated on chain. Governance may only transition an existing circuit's status
  (`ACTIVE -> DISABLED` for any kind; `ACTIVE -> WITHDRAW_ONLY -> DISABLED` for
  `SHIELD_CIRCUIT_KIND_V1_WITHDRAW` and `SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT`
  circuits only); it cannot upload or mutate a
  verifying key.
- **Address-to-Field Mapping (`address_to_fr`)**: A canonical 20-byte Cosmos/EVM
  account address is zero-padded on the left to 32 big-endian bytes (representing
  a 160-bit unsigned integer `< 2^160 < r`).

## 2. Two-Stage Note Commitment, Viewing Keys, and Unique Nullifiers

Domain constants are small fixed BN254 `Fr` integers:

- `DOMAIN_SPEND_PK = 1`
- `DOMAIN_NULLIFIER_KEY = 2`
- `DOMAIN_NOTE_SECRET = 3`
- `DOMAIN_NULLIFIER = 4`

Key generation and viewing-key separation:

- Spend secret `sk` MUST be generated uniformly at random with at least 248 bits
  of entropy (e.g., CSPRNG reduced/masked into `[1, r - 1]`) and MUST NEVER be
  derived from any wallet signature.
- Note randomness `rho` MUST be freshly generated with at least 248 bits of
  independent entropy per note (deposit, change, merge-split output, or session
  refund target).
- `pk = Poseidon2(DOMAIN_SPEND_PK, sk)`
- `nk = Poseidon2(DOMAIN_NULLIFIER_KEY, sk)`
- Sharing `(deposit_addr_fr, pk, nk)` together with viewing-key decryption material
  for encrypted memos grants **read-only audit visibility** over all deposits,
  changes, refunds, and nullifiers without revealing `sk` or enabling spends.

Note and nullifier formulas:

- `note_secret = Poseidon3(DOMAIN_NOTE_SECRET, pk, rho)`
- `owner_binding = Poseidon2(deposit_addr_fr, note_secret)`
- `note_commitment = Poseidon3(amount, owner_binding, salt)`
- `nullifier = Poseidon4(DOMAIN_NULLIFIER, nk, rho, leaf_index)`

Why `leaf_index` enters `nullifier`:

- Every inserted leaf in the append-only depth-32 tree receives a strictly unique
  `leaf_index` (`0 <= leaf_index < 2^32`), which is already a private Merkle-path
  witness inside every spend circuit.
- Binding `leaf_index` into `nullifier` guarantees distinct nullifier preimages
  across all leaves in the tree even if a faulty client reused `rho` across
  ordinary notes (`salt = 0`) or across refunds; uniqueness of the resulting
  nullifiers rests on Poseidon collision resistance. Duplicate identical
  commitments inserted at different indices remain independently spendable.

Salt and refund provenance rules:

- Direct deposits (`MsgDepositShield`), change outputs, and merge-split outputs use
  `salt = 0`.
- Session withdrawal and close refunds inserted into the shielded pool derive a
  per-payout unique salt from `TRUEOPEN_SHIELD_REFUND_SALT_V1`:
  `salt = bytes32_to_fr_253(H_FIELDS_V1("TRUEOPEN_SHIELD_REFUND_SALT_V1", utf8(chain_id), raw32(session_id), u64_be(payout_seq)))`
  where `payout_seq >= 1` is allocated atomically from persistent
  `ShieldSessionRefundStateV1.next_payout_seq` (initialized to `1` at
  `MsgCreateShieldedSession` and preserved across partial withdrawals, final close,
  and Genesis export/import).
- `ShieldSessionRefundStateV1.refund_encrypted_memo` is copied onto every queued
  `ShieldPendingRefundV1` and persisted on the resulting `ShieldNoteLeafV1` along
  with `ShieldRefundProvenanceV1(session_id, payout_seq)`, so full deterministic
  recovery from `Query.Note` / `Query.Notes` never depends on ephemeral event retention.

## 3. Depth-32 Poseidon Incremental Merkle Tree and Root Window Liveness

- Depth is fixed at `32` (maximum `2^32` leaves).
- Empty leaf value is `0` (`Fr(0)`). Zero (`0`) MUST NEVER be accepted or inserted
  as a real note commitment leaf.
- Level `d` empty subtree hash: `zero[0] = 0`, `zero[d+1] = Poseidon2(zero[d], zero[d])`.
- Internal node hash: `Poseidon2(left, right)`.
- **Capacity Reservation**: `ShieldTreeState.reserved_close_leaf_slots` tracks one
  reserved leaf slot for every open shielded-funded isolated session (`+1` on
  `MsgCreateShieldedSession`, `-1` when that session's final close converts its
  reserved slot into a queued or inserted refund leaf).
  - Before accepting any deposit or spend that inserts `L` immediate leaves and
    opens `C` new shielded sessions (`C = 1` for `MsgCreateShieldedSession`, `0`
    otherwise), admission MUST verify:
    `next_leaf_index + pending_refund_count + reserved_close_leaf_slots + L + C <= 2^32`.
  - A **partial withdrawal** (`MsgWithdrawSession(AMOUNT)`) of a shielded session
    consumes an additional unreserved slot (requiring
    `next_leaf_index + pending_refund_count + reserved_close_leaf_slots + 1 <= 2^32`)
    while leaving `reserved_close_leaf_slots` intact for the eventual final close.
  - A **final close** (`MsgWithdrawSession(CLOSE)` or lifecycle idle-to-close sweep)
    consumes its pre-reserved slot (`reserved_close_leaf_slots -= 1`, converting to
    `pending_refund_count += 1` or direct leaf insertion), so final close can never
    be stranded by tree capacity exhaustion.
- **Root History & Minimum Note Age Liveness**:
  - Every distinct committed root is stored with its immutable
    `first_committed_height` (never overwritten if the same root is ever re-observed;
    multiple inserts within the same block each record the block's height).
  - For a spend proof referencing root `R` at `current_height`, using checked
    unsigned arithmetic:
    1. `R` MUST exist in `root_history` with `first_committed_height <= current_height`
       (future roots are rejected).
    2. **Minimum age**: `current_height >= first_committed_height + shield_min_note_age_blocks`.
    3. **Maximum age**: If `R != current_root` (superseded historical root),
       `current_height - first_committed_height <= shield_root_history_blocks`
       (enforced even when `shield_min_note_age_blocks == 0`). If `R == current_root`,
       maximum age does NOT expire `R`, so idle pools never strand live notes.
  - `Query.MerkleProof` accepts an optional `at_leaf_count` so clients can obtain
    a witness for a qualifying mature historical root when `shield_min_note_age_blocks > 0`,
    or reconstruct any prefix tree deterministically from append-only `Query.Notes`.

## 4. Circuit Statements, Conservation, Nullifier Uniqueness, and Public Input Order

Admission requirements common to ALL FOUR spend messages
(`MsgCreateShieldedSession`, `MsgDepositShieldedSession`, `MsgMergeSplitShield`,
`MsgWithdrawShield`):

1. `!shield_paused`.
2. Exact `circuit_version` lookup: matching `ShieldCircuitKindV1` (or
   `SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT`),
   `current_height >= activated_height`, `len(IC) == public_input_count + 1`, and
   status `ACTIVE` (or `WITHDRAW_ONLY` exclusively for `MsgWithdrawShield`).
3. `len(nullifiers) == circuit.input_count`; every nullifier is canonical `< r`,
   all nullifiers in the message are **pairwise distinct**, and none exists in the
   single pool-wide `ShieldNullifierEntryV1` spent set (shared across all actions
   and circuit versions). Check-and-mark is atomic within the message transaction.
4. **Mandatory In-Circuit Ownership, Membership, and Same-Deposit-Address Constraints**:
   Every spend circuit MUST enforce all of the following using a single shared
   private `deposit_addr_fr` witness across the entire proof:
   - **Per-input ownership & membership (`i = 0 .. k-1`)**:
     - Derive `pk_i = Poseidon2(DOMAIN_SPEND_PK, sk_i)` and
       `nk_i = Poseidon2(DOMAIN_NULLIFIER_KEY, sk_i)`.
     - Derive `note_secret_i = Poseidon3(DOMAIN_NOTE_SECRET, pk_i, rho_i)`,
       `owner_binding_i = Poseidon2(deposit_addr_fr, note_secret_i)`, and
       `cm_i = Poseidon3(amount_i, owner_binding_i, salt_i)`.
     - Decompose `leaf_index_bits_i = Num2Bits(32)(leaf_index_i)` and constrain the
       depth-32 Poseidon Merkle root computed from `(cm_i, leaf_index_bits_i, path_i[0..31])`
       to equal the public `merkle_root`.
     - Derive `nullifier_i = Poseidon4(DOMAIN_NULLIFIER, nk_i, rho_i, leaf_index_i)`
       using that **exact same constrained `leaf_index_i`** (from the same 32 path
       bits) and constrain `nullifier_i === public_nullifier_i`.
   - **Output & change address binding**: Every nonzero output/change note MUST
     derive `out_owner_binding = Poseidon2(deposit_addr_fr, Poseidon3(DOMAIN_NOTE_SECRET, out_pk, out_rho))`
     and `out_cm = Poseidon3(out_amount, out_owner_binding, 0)` using that exact
     same private `deposit_addr_fr`.
   - **Session refund binding (`CREATE_SESSION` and `DEPOSIT_SESSION`)**: Constrain
     `public_refund_owner_binding === Poseidon2(deposit_addr_fr, Poseidon3(DOMAIN_NOTE_SECRET, refund_pk, refund_rho))`
     using that exact same private `deposit_addr_fr`.
   - **Withdrawal address binding (`WITHDRAW`)**: Constrain
     `deposit_addr_fr === public_recipient_addr_fr`.
5. **Amount Range Checks**: Every amount (`initial_deposit`, `admin_reserve`,
   `deposit_amount`, `withdraw_amount`, `relay_fee`, and all private input/output
   note amounts) is constrained in-circuit to `uint64` (`Num2Bits(64)`).
6. **Zero-Output Biconditional**: Every change or merge-split output slot MUST
   enforce `out_amount == 0 <=> out_commitment == 0` in-circuit. On chain, an
   all-zero commitment skips tree insertion and requires its corresponding encrypted
   memo to be empty; any nonzero commitment MUST be canonical `< r` and inserted.
7. **Value Conservation & Fixed-Denomination Dust Policy**:
   - `MsgCreateShieldedSession`:
     `sum(in_amounts) == initial_deposit + admin_reserve + relay_fee + change_amount`
     (`initial_deposit` transfers from shield pool to `task_escrow`; `admin_reserve`
     transfers from shield pool to the newly created one-time owner account;
     `relay_fee` transfers from shield pool to `relayer_address`).
     Requires Task `isolated_session_enabled == true` and
     `SESSION_FUNDER_KIND_V1_SHIELD_POOL` enabled in Task `isolated_session_funder_types`.
     Keeper independently verifies strict low-S `owner_proof_signature` over
     `TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1` (with canonical `< r` `refund_owner_binding`)
     and enforces Task's one-time-owner isolation rules.
   - `MsgDepositShieldedSession`:
     `sum(in_amounts) == deposit_amount + relay_fee + change_amount`
     (`deposit_amount` transfers from shield pool to `task_escrow`; `relay_fee`
     transfers to `relayer_address`). Ordinary `task.v1.MsgDepositSession` MUST
     reject `SHIELD_POOL`-funded sessions. Resulting session `balance` MUST NOT
     exceed `2^64 - 1` (`uint64` max) so every future withdrawal or close refund
     fits in a single `uint64` note.
   - `MsgMergeSplitShield`:
     `sum(in_amounts) == sum(out_amounts) + relay_fee`
     (`relay_fee` transfers from shield pool to `relayer_address`). At least one
     output commitment MUST be nonzero.
   - `MsgWithdrawShield`:
     `sum(in_amounts) == withdraw_amount + relay_fee + change_amount`
     (`withdraw_amount` transfers from shield pool to `recipient_address`; `relay_fee`
     transfers to `signer_address` when relayed, or must be `0` when
     `signer_address == recipient_address`).
   - **Sub-minimum-denomination residual dust**: By privacy design, `MsgWithdrawShield`
     only accepts fixed amounts in `shield_denominations` so withdrawal values do not
     become a linkability fingerprint. Non-denomination refunds from session close and
     sub-minimum-denomination residual balances (`< min(shield_denominations)`) cannot
     be withdrawn standalone; they remain spendable inside the pool by merging with
     other non-denomination refund notes (via `MsgMergeSplitShield`) to reach a
     withdrawable denomination or by spending together in multi-input session funding
     (`MsgCreateShieldedSession` / `MsgDepositShieldedSession`) and relay fees.
     Any final unwithdrawable residual per depositor is strictly bounded below
     `min(shield_denominations)`, which governance sets via the smallest tier in
     `shield_denominations`.
8. **Pool Accounting**: `pool_balance_total` tracks active notes plus queued
   `pending_refunds` and equals the shield pool module account balance. Returning
   session refunds from `task_escrow` are exempt from `shield_pool_cap` and
   `shield_paused`.
9. **Public Input Binding**: `binding_hash_fr` is constrained in-circuit (quadratic
   constraint `binding_hash_fr * binding_hash_fr === binding_sq`) so proofs are
   non-malleable over all transaction metadata, circuit version, and memos.

Ordered BN254 `Fr` public inputs for each `ShieldCircuitKindV1`
(`k = input_count`, `m = output_count`):

1. **`SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION`** (`k + 7` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, initial_deposit, admin_reserve, relay_fee, change_commitment, refund_owner_binding, binding_hash_fr]`
2. **`SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION`** (`k + 6` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, deposit_amount, relay_fee, change_commitment, refund_owner_binding, binding_hash_fr]`
   (chain reads `refund_owner_binding` from `StreamState.refund_target.note_commitment`,
   proving the top-up depositor matches the session creator's `deposit_addr_fr`).
3. **`SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT`** (`k + m + 3` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, output_commitment_0, ..., output_commitment_{m-1}, relay_fee, binding_hash_fr]`
4. **`SHIELD_CIRCUIT_KIND_V1_WITHDRAW`** (`k + 6` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, recipient_addr_fr, withdraw_amount, relay_fee, change_commitment, binding_hash_fr]`
   (circuit enforces `deposit_addr_fr === recipient_addr_fr`).
5. **`SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT`** (`k = 2, m = 2`, fixed `10` public inputs):
   `[merkle_root, nullifier_0, nullifier_1, out_commitment_0, out_commitment_1, public_outflow, relay_fee, ext_lock_fr, action_kind, binding_hash_fr]`
   where `action_kind in {1 (CREATE_SESSION), 2 (DEPOSIT_SESSION), 3 (MERGE_SPLIT), 4 (WITHDRAW)}`,
   `out_commitment_0` is `change_commitment` (or `output_commitments[0]` for `MERGE_SPLIT`),
   `out_commitment_1` is `0` (or `output_commitments[1]` for `MERGE_SPLIT`),
   `public_outflow` is `initial_deposit + admin_reserve` (`CREATE_SESSION`), `deposit_amount` (`DEPOSIT_SESSION`), `0` (`MERGE_SPLIT`), or `withdraw_amount` (`WITHDRAW`),
   and `ext_lock_fr` is `refund_owner_binding` (`CREATE_SESSION`, `DEPOSIT_SESSION`), `0` (`MERGE_SPLIT`), or `recipient_addr_fr` (`WITHDRAW`).

## 5. Binding Hash Domains (`H_FIELDS_V1` -> `bytes32_to_fr_253`)

All domains below use canonical `H_FIELDS_V1` framing (`u64_be(len) || part` for
the domain tag and each top-level field; nested frames apply the same `FRAME_V1`
length-prefixed encoding recursively). All amounts are validated as canonical
non-negative base-10 integers fitting in `uint64` and encoded as `u64_be`. All
addresses are encoded as canonical 20-byte address codec bytes.

- **`TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1`** (17 top-level fields):
  1. `schema_version`: `u32_be(1)`
  2. `chain_id`: `utf8(chain_id)`
  3. `circuit_version`: `u32_be(circuit_version)`
  4. `relayer_address`: `raw20(relayer_address)`
  5. `owner_pubkey`: `raw33(owner_pubkey)`
  6. `initial_builder`: `raw20(initial_builder)`
  7. `has_session_key`: `bool` (`0x00` if `session_key` is absent, `0x01` if present)
  8. `session_key_address`: raw20 delegate address from `session_key.session_key` when present, or empty bytes (`""`) when absent
  9. `session_key_expiry_height`: `u64_be(session_key.expiry_height)` when present, or `u64_be(0)` when absent
  10. `session_key_spend_cap`: `u64_be(session_key.spend_cap)` when present, or `u64_be(0)` when absent
  11. `refund_owner_binding`: `raw32(refund_owner_binding)`
  12. `initial_deposit`: `u64_be(initial_deposit)`
  13. `admin_reserve`: `u64_be(admin_reserve)`
  14. `relay_fee`: `u64_be(relay_fee)`
  15. `change_commitment`: `raw32(change_commitment)`
  16. `change_encrypted_memo`: raw bytes of `change_encrypted_memo` (empty when absent)
  17. `refund_encrypted_memo`: raw bytes of `refund_encrypted_memo` (empty when absent)

- **`TRUEOPEN_SHIELD_DEPOSIT_SESSION_BINDING_V1`** (10 top-level fields):
  1. `schema_version`: `u32_be(1)`
  2. `chain_id`: `utf8(chain_id)`
  3. `circuit_version`: `u32_be(circuit_version)`
  4. `relayer_address`: `raw20(relayer_address)`
  5. `session_id`: `raw32(session_id)`
  6. `refund_owner_binding`: `raw32(refund_owner_binding)`
  7. `deposit_amount`: `u64_be(deposit_amount)`
  8. `relay_fee`: `u64_be(relay_fee)`
  9. `change_commitment`: `raw32(change_commitment)`
  10. `change_encrypted_memo`: raw bytes of `change_encrypted_memo` (empty when absent)

- **`TRUEOPEN_SHIELD_MERGE_SPLIT_BINDING_V1`** (7 top-level fields):
  1. `schema_version`: `u32_be(1)`
  2. `chain_id`: `utf8(chain_id)`
  3. `circuit_version`: `u32_be(circuit_version)`
  4. `relayer_address`: `raw20(relayer_address)`
  5. `output_commitments`: one nested `FRAME_V1` field containing `u32_be(element_count)` followed by each `raw32(output_commitment_i)` (zero32 for unused slots)
  6. `relay_fee`: `u64_be(relay_fee)`
  7. `encrypted_memos`: one nested `FRAME_V1` field containing `u32_be(element_count)` followed by each raw `encrypted_memo_i` bytes (count is `0` when omitted, or `len(output_commitments)` when supplied)

- **`TRUEOPEN_SHIELD_WITHDRAW_BINDING_V1`** (9 top-level fields):
  1. `schema_version`: `u32_be(1)`
  2. `chain_id`: `utf8(chain_id)`
  3. `circuit_version`: `u32_be(circuit_version)`
  4. `signer_address`: `raw20(signer_address)`
  5. `recipient_address`: `raw20(recipient_address)`
  6. `withdraw_amount`: `u64_be(withdraw_amount)`
  7. `relay_fee`: `u64_be(relay_fee)`
  8. `change_commitment`: `raw32(change_commitment)`
  9. `change_encrypted_memo`: raw bytes of `change_encrypted_memo` (empty when absent)

- **`TRUEOPEN_SHIELD_REFUND_SALT_V1`** (3 top-level fields):
  1. `chain_id`: `utf8(chain_id)`
  2. `session_id`: `raw32(session_id)`
  3. `payout_seq`: `u64_be(payout_seq)` (`>= 1`)

## 6. Relayed Submission, Privacy Scope, and DoS Bounds

- `MsgCreateShieldedSession`, `MsgDepositShieldedSession`, and `MsgMergeSplitShield`
  MUST be signed by an active `BuilderSet` member (`relayer_address`), with
  `relay_fee <= shield_relay_fee_max`.
- `MsgWithdrawShield` may be signed directly by `recipient_address` (`relay_fee == 0`),
  or by an active `BuilderSet` member (`relay_fee <= shield_relay_fee_max`).
  Because withdrawals reveal `recipient_address` on chain by design, relaying a
  withdrawal only removes the requirement for the recipient wallet to pay gas
  directly and does not conceal `recipient_address` from the relayer.
- `nexus.v1.ShieldRelayService` is native gRPC-only (no HTTP/REST projection) and
  intentionally omits wallet authentication. Builders MUST apply ingress rate
  limiting, concurrency caps, and cheap stateless checks (pause flag, circuit
  lookup and status, proof length, canonical `Fr` bounds, root window, unused
  nullifiers, `relay_fee` bounds) before running Groth16 pairing checks.
