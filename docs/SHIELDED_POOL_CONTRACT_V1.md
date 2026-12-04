# Shielded Pool Wire Contract V1

This document specifies the cross-language cryptographic encoding, note commitment
structure, circuit public input order, and `H_FIELDS_V1` binding hashes for the
`shield.v1` and `nexus.v1.ShieldRelayService` wire surface.

## 1. Curve, Field Elements, and Proof Encoding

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
- **Groth16 Proof Encoding (128 bytes)**:
  `A (32B compressed G1) || B (64B compressed G2) || C (32B compressed G1)` using
  canonical gnark-crypto compressed point encoding (top two bits in `{0b10, 0b11}`,
  coordinates strictly below base field modulus, on curve, prime-order subgroup,
  non-infinity).
- **Verifying Key Encoding**:
  `Alpha (64B raw G1) || Beta (128B raw G2) || Gamma (128B raw G2) || Delta (128B raw G2) || u32_be(len(IC)) || IC[0] || ... || IC[len(IC)-1]`
  (each `IC[i]` is 64B raw G1). Every point must be canonical, on curve, in the
  prime-order subgroup, and non-infinity.
- **Address-to-Field Mapping (`address_to_fr`)**: A canonical 20-byte Cosmos/EVM
  account address is zero-padded on the left to 32 big-endian bytes (representing
  a 160-bit unsigned integer `< 2^160 < r`).

## 2. Two-Stage Note Commitment, Viewing Keys, and Nullifiers

In-circuit hashing uses circomlib-compatible Poseidon over BN254 `Fr`. Domain
constants are small fixed `Fr` integers:

- `DOMAIN_SPEND_PK = 1`
- `DOMAIN_NULLIFIER_KEY = 2`
- `DOMAIN_NOTE_SECRET = 3`
- `DOMAIN_NULLIFIER = 4`

Key derivation from user spend secret `sk` (never derived from a wallet signature):

- `pk = Poseidon2(DOMAIN_SPEND_PK, sk)`
- `nk = Poseidon2(DOMAIN_NULLIFIER_KEY, sk)`

Sharing `(deposit_addr_fr, pk, nk)` together with note randomness or viewing-key
decryption material grants **read-only audit visibility** over deposits, changes,
refunds, and nullifiers without revealing `sk` or enabling spends.

Note structure:

- `note_secret = Poseidon3(DOMAIN_NOTE_SECRET, pk, rho)`
- `owner_binding = Poseidon2(deposit_addr_fr, note_secret)`
- `note_commitment = Poseidon3(amount, owner_binding, salt)`
- `nullifier = Poseidon4(DOMAIN_NULLIFIER, nk, rho, salt)`

Salt rules:

- Direct deposits (`MsgDepositShield`), change outputs, and merge-split outputs use
  `salt = 0`.
- Session withdrawal and close refunds inserted into the shielded pool derive a
  per-payout unique salt from `TRUEOPEN_SHIELD_REFUND_SALT_V1`:
  `salt = bytes32_to_fr_253(H_FIELDS_V1("TRUEOPEN_SHIELD_REFUND_SALT_V1", utf8(chain_id), raw32(session_id), u64_be(payout_seq)))`
  where `payout_seq >= 1` increments monotonically per session refund payout. This
  guarantees distinct commitments and nullifiers across multiple partial withdrawals
  and final session close without requiring the user to be online.

## 3. Depth-32 Poseidon Incremental Merkle Tree

- Depth is fixed at `32` (`2^32` leaves).
- Empty leaf value is `0` (`Fr(0)`).
- Level `d` empty subtree hash: `zero[0] = 0`, `zero[d+1] = Poseidon2(zero[d], zero[d])`.
- Internal node hash: `Poseidon2(left, right)`.
- **Minimum Note Age Window**: When `shield_min_note_age_blocks > 0`, a spend proof
  referencing root `R` committed at height `H_root` is accepted only when
  `current_height - shield_root_history_blocks <= H_root <= current_height - shield_min_note_age_blocks`.
  This enforces a minimum deposit-to-spend delay without revealing which leaf is spent.

## 4. Public Input Ordering by Circuit Kind

Every spend circuit enforces:
1. All input amounts (`amount_i`), output/change amounts, `initial_deposit`/`deposit_amount`/`withdraw_amount`, `admin_reserve`, and `relay_fee` are 64-bit unsigned integers (`Num2Bits(64)`).
2. Every input note opens to `merkle_root` under the same private `deposit_addr_fr`, with valid `sk -> (pk, nk)` and matching `nullifier_i`.
3. Every nonzero output/change commitment and `refund_owner_binding` uses that exact same `deposit_addr_fr`; a zero change/output amount constrains its commitment to `0`.
4. Exact value conservation across inputs, public outflows, relay fee, and outputs.
5. `binding_hash_fr` is constrained in-circuit (quadratic dummy constraint `binding_hash_fr * binding_hash_fr === binding_sq`) so proofs are non-malleable over all transaction metadata.

Ordered `Fr` public inputs for each `ShieldCircuitKindV1` (with `k = input_count`, `m = output_count`):

1. **`SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION`** (`k + 7` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, initial_deposit, admin_reserve, relay_fee, change_commitment, refund_owner_binding, binding_hash_fr]`
2. **`SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION`** (`k + 6` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, deposit_amount, relay_fee, change_commitment, refund_owner_binding, binding_hash_fr]`
   (the chain supplies `refund_owner_binding` from `StreamState.refund_target.note_commitment`, proving the top-up depositor matches the session creator's `deposit_addr_fr`).
3. **`SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT`** (`k + m + 3` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, output_commitment_0, ..., output_commitment_{m-1}, relay_fee, binding_hash_fr]`
4. **`SHIELD_CIRCUIT_KIND_V1_WITHDRAW`** (`k + 6` public inputs):
   `[merkle_root, nullifier_0, ..., nullifier_{k-1}, recipient_addr_fr, withdraw_amount, relay_fee, change_commitment, binding_hash_fr]`
   (the circuit constrains `deposit_addr_fr === recipient_addr_fr`).

## 5. Binding Hash Domains (`H_FIELDS_V1` -> `bytes32_to_fr_253`)

All amounts are validated as canonical non-negative base-10 integers fitting in
`uint64` and framed as `u64_be`. All addresses are framed as canonical 20-byte
address codec bytes.

- **`TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1`**:
  `u32_be(schema_version=1)`, `utf8(chain_id)`, `address_bytes(relayer_address)`,
  `raw33(owner_pubkey)`, `address_bytes(initial_builder)`,
  `u8(session_key_present)`, `bytes(session_key_or_empty)`,
  `u64_be(session_key_expiry_height)`, `u64_be(session_key_spend_cap)`,
  `raw32(refund_owner_binding)`, `u64_be(initial_deposit)`,
  `u64_be(admin_reserve)`, `u64_be(relay_fee)`, `raw32(change_commitment)`
- **`TRUEOPEN_SHIELD_DEPOSIT_SESSION_BINDING_V1`**:
  `u32_be(schema_version=1)`, `utf8(chain_id)`, `address_bytes(relayer_address)`,
  `raw32(session_id)`, `raw32(refund_owner_binding)`,
  `u64_be(deposit_amount)`, `u64_be(relay_fee)`, `raw32(change_commitment)`
- **`TRUEOPEN_SHIELD_MERGE_SPLIT_BINDING_V1`**:
  `u32_be(schema_version=1)`, `utf8(chain_id)`, `address_bytes(relayer_address)`,
  `u32_be(output_count)`, `raw32(output_commitment_0)...`, `u64_be(relay_fee)`
  (where `output_commitments` are framed as a nested frame `[u32_be(element_count), raw32(item_0), ...]`).
- **`TRUEOPEN_SHIELD_WITHDRAW_BINDING_V1`**:
  `u32_be(schema_version=1)`, `utf8(chain_id)`, `address_bytes(signer_address)`,
  `address_bytes(recipient_address)`, `u64_be(withdraw_amount)`,
  `u64_be(relay_fee)`, `raw32(change_commitment)`
- **`TRUEOPEN_SHIELD_REFUND_SALT_V1`**:
  `utf8(chain_id)`, `raw32(session_id)`, `u64_be(payout_seq)`

## 6. Relayed Submission and Authorization

- `MsgCreateShieldedSession`, `MsgDepositShieldedSession`, and `MsgMergeSplitShield`
  MUST be signed by an active `BuilderSet` member (`relayer_address`), with
  `relay_fee <= shield_relay_fee_max`.
- `MsgWithdrawShield` may be signed directly by `recipient_address` (`relay_fee == 0`),
  or by an active `BuilderSet` member (`relay_fee <= shield_relay_fee_max`).
- `nexus.v1.ShieldRelayService` intentionally omits wallet authentication. Builders
  should perform cheap stateless checks (pause flag, circuit status, proof length,
  canonical `Fr` bounds, root window, unused nullifiers, `relay_fee` bounds, and
  local Groth16 verification) before broadcasting on-chain.
