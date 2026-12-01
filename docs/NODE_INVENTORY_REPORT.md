# Node inventory report

`nexus.v1.IngressAPI.ReportNodeInventory` lets a Cortex node publish the GPUs
of its host, signed by the operator's current service key, to every Builder it
is connected to. Builders store the latest report per operator and serve it,
unchanged, through `ListNodeInventories` and `GetNodeInventory`. Explorers pull
from all Builders and verify each report against the chain themselves.

A report is **display data**. It never enters dispatch, settlement, slashing or
any chain message, and acceptance is not proof that the hardware exists: the
operator reports it and nobody can verify it. Display it as operator-reported.
There is no chain state, Msg, Query or event, and no chain upgrade.

The design and the comparison with on-chain registration are in the monorepo
proposal for ADR-0045 (option C).

## Report and signing

`NodeInventoryReportV1` fields, in field-number order:

| # | Field | Bound |
|---|---|---|
| 1 | `chain_id` | equals the receiving Builder's chain |
| 2 | `operator_address` | canonical lowercase `trueopen` Bech32 of a registered Cortex node |
| 3 | `service_authorization_nonce` | non-zero; must equal the current binding nonce |
| 4 | `report_sequence` | non-zero; strictly increasing per operator (Unix milliseconds recommended) |
| 5 | `issued_height` | chain height Cortex observed when signing |
| 6 | `expiry_height` | `issued_height < expiry_height <= issued_height + max_validity_blocks` |
| 7 | `region` | empty, or upper-case ISO 3166-1 alpha-2 |
| 8 | `cortex_version` | 1..64 printable ASCII bytes |
| 9 | `driver_version` | 0..32 printable ASCII bytes |
| 10 | `cuda_version` | 0..16 printable ASCII bytes |
| 11 | `gpus` | 1..16 `GpuDeviceV1`, strictly ascending unique `index` |
| 12 | `service_signature` | raw64 low-S; not part of the digest |

`GpuDeviceV1`: `index` 0..15; `product_name` 1..64 printable ASCII bytes,
exactly as the driver reports it; `memory_total_mib` 1..1048576; `uuid_hash`
non-zero raw32.

The signing digest is `TRUEOPEN_NODE_INVENTORY_REPORT_V1` over fields 1 to 11
in that order, `gpus` as the canonical repeated frame of `GpuDeviceV1` frames
(`dispatch.SigningDigest("nexus.v1.NodeInventoryReportV1", raw)`). The signer
is the operator's **current** service key, signed directly over the 32-byte
digest. Return it as `0x` plus 64 lowercase hex digits in `report_digest`.

`uuid_hash = H_FIELDS_V1("TRUEOPEN_GPU_UUID_V1", lower(uuid))`
(`dispatch.GPUUUIDHash`). The driver's UUID text is lower-cased and must then
match `gpu-` followed by the 8-4-4-4-12 hex groups; other text is refused, not
normalised further. It lets consumers count a card that several operators on
one host report once, without publishing the UUID.

Product names are not canonicalised in the signed report. Mapping driver names
to display model names is the consumer's table, so it can change without a
Cortex release or a re-signature.

## Builder admission

`dispatch.ValidateNodeInventoryReport(raw, max_validity_blocks)` applies the
stateless bounds above with strict decoding (unknown fields, duplicate
singular fields and wrong wire types are refused). Then, in order:

1. `chain_id` equals the Builder's chain.
2. The operator is a registered Cortex node.
3. `service_authorization_nonce` equals the current binding of an ACTIVE key,
   and the signature verifies under that key. Never use a previous key or a
   caller-supplied public key.
4. `issued_height <= tip + 20` and `expiry_height > tip`.
5. Compare `(service_authorization_nonce, report_sequence)` with the stored
   report of the operator:
   - same digest: `accepted = true, idempotent = true`, not rate limited;
   - greater: replace;
   - equal key, different digest: `InvalidArgument`, `NEXUS_INVENTORY_CONFLICT`;
   - smaller: `FailedPrecondition`, `NEXUS_INVENTORY_STALE`, with
     `stored_sequence` set so the reporter can sign a higher sequence.
6. Accept at most one new report per operator per minimum interval (60 s
   recommended); otherwise `ResourceExhausted`, `NEXUS_INVENTORY_RATE_LIMITED`.

Errors acknowledge nothing. A Builder that does not implement the methods
answers `Unimplemented`; reporters treat that as "not supported here" and try
again much later, without affecting dispatch.

## Storage and reads

Keep only the latest report per operator, as received, with its digest and the
receive time. Expired reports may be kept for a while and are returned only
with `include_expired`.

`NodeInventoryEntryV1.key_status` is read against the chain at answer time:
`CURRENT`, `STALE_NONCE` after a key rotation, or `REVOKED`. Cortex re-signs
after a rotation; stored reports are not rewritten.

`BuilderNodeViewV1` is the Builder's own, **unsigned** observation of the node:
whether an authenticated `DispatchStream` is open and since when, and the time,
Profiles and free slot count of the last verified standing handraise. It is
one Builder's statement; consumers combine several Builders and must not treat
one Builder's view as a fact.

`ListNodeInventories` orders entries by operator address; `page_size` is 1..500
and 0 means 100. Both reads are public and should be rate limited per client.

## Consumers

- Verify every report independently with the chain's current service key for
  the operator; drop reports that do not verify and note which Builder served
  them.
- For one operator, take the verified report with the greatest
  `(service_authorization_nonce, report_sequence)` across Builders.
- Count physical GPUs by distinct `uuid_hash` over current, unexpired reports.

## Vectors

- `testdata/v1/task/dispatch_v1.json`, `nexus_v1_nodeinventoryreportv1`: a
  two-GPU report with protobuf bytes, preimage, digest and a fixture-key
  signature.
- `testdata/v1/task/node_inventory_v1.json`: GPU UUID hashes (lower- and
  upper-case input) and refused UUID text, the report's typed fields with
  mutation rows, and stateless validation rejects.
