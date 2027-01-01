# Phase 1 direct dispatch and session prefunding

This is a coordinated, breaking contract for a fresh genesis. It does not
support replay, migration, old sessions, old parameter commitments or old
message decoders from a retained Phase 0 chain. Publish a reviewed release and
pin its immutable tag and descriptor digest in every consumer before activation.
This document specifies the v0.6.0 contract.

## Contract coverage

| Area | Source and public behavior |
| --- | --- |
| Standing offers and dispatch | `task/v1/dispatch.proto`: signed standing handraises, admission roots/proofs, per-round rosters, tickets, accept/reject facts and complete records |
| Chain admission and takeover | `msg_dispatch.proto`: independently admitted dispatch/takeover entries, distinct entry identities and bounded per-item results |
| Session funds and authorization | `session.proto`, `msg_session.proto`: initial prefund/Builder binding, deposits, delayed withdrawals/CLOSE, key changes, cancellation and pending takeover |
| Compensation and challenges | Task dispatch state/messages and Hub fault state: retained winner exclusions, rebuttable claims, omission/draw/skip/roster challenges and double-dispatch proofs |
| Historical weight inputs | `hub/v1/dispatch.proto`, `candidate_pool.proto`: epoch snapshot inputs and optional profile-specific membership/weight query |
| Builder operations | `hub/v1/dispatch.proto`, VRF messages: permissionless compensation funding and separate Builder/Validator VRF identities |
| Direct transport | `nexus/v1/dispatch.proto`, `ingress.proto`: typed duplex stream, stream binding/cursors, input retrieval, notices, output resume and complete rosters |
| Output and receipts | `InferReceiptV3`, `OutputStreamHeaderV2`, subscriptions/resume: one `dispatch_ticket_hash` identifies the attempt throughout delivery |
| Lifecycle and recovery | Task/Hub Genesis, queries and events include the new primary facts; consumers rebuild derived indexes rather than trust imported copies |
| Governed parameter recovery | Task Genesis retains superseded parameter bodies and non-current Task/Session version overrides; refcounts and height/prune indexes are derived |
| Verification | Bounded verifier value-contradiction payloads, strict decode/digest, compact receipts, paginated query and event 30 are active at genesis; joint random-position opening remains inactive |

Each activated epoch snapshot header freezes `worker_stake_weight_ppm` and
`worker_performance_weight_ppm` (state fields 17/18, query header fields 13/14).
Their checked sum is 1,000,000; either coefficient may be zero. READY headers leave both zero.
Activation saves the applicable Worker policy once, and later parameter
updates cannot alter it. Member-weight queries and dispatch challenges combine
that saved policy with the same snapshot's member/profile facts, never current
Task parameters. Genesis and retained expired/pruned activated headers preserve
the policy. The existing pool hash commits membership; these scoring facts do
not change its registered preimage.

Task Genesis fields 90–92 preserve parameter-version behavior after governance:
`TaskParamsHistoryState` retains version/body/update/supersession heights, and two
lists share `ParamsVersionBindingState` for non-current Task and Session overrides.
An omitted object uses the imported current version. Reject duplicate or unknown
objects, current-version overrides, missing historical bodies and invalid heights;
rebuild complete private bindings, checked refcounts and both historical indexes.
The current body is stored once. A historical version with no object references
still survives through its supersession epoch, so a delayed first activation can
resolve the policy effective at its exact epoch reference height. Same-height
updates select the highest version. Retirement after that floor is bounded by
the existing visited/serialized/global budgets; referenced versions survive until
their last object retires. No fallback may reinterpret an old object using current
parameters, and explicit live-parameter exceptions keep their existing behavior.

The old NATS/BusEnvelope package, per-task Worker handraise union, Worker
assignment beacon, Builder ranking and selection anchor are retired. Verifier
handraises, future-beacon selection and verification rounds remain separate.
Task Builders are the complete immutable BuilderSet snapshot, ordered with the
dispatching Builder first and the remaining members in cyclic snapshot order.

## Canonical bytes and shared implementation

Shared FaultKind and DispatchChallengeKindV1 live in shared.v1 because Task facts
and Hub fault records both consume them. No owner-package aliases are retained.

`dispatch/` owns the generated-code-free canonical decoder, signing projections,
compact low-S signature verification, objective-evidence identity, weighted draw
and Merkle/MMR primitives. Tools import the same package. Consumers must reuse
it rather than copy signing tables, proof parsers, tree algorithms or domain
constants into their own modules. Descriptor validation checks the pinned
message tables against the schema built in CI.

The ordered projections are registered in `registry/v1/domains.json` and pinned
by language-neutral fixtures. Hashing uses existing canonical framing; raw
protobuf serialization is not a hash preimage. Nested and repeated values keep
their explicit framing, ordering and counts. An optional absent value differs
from a present zero. Detached signature bytes never enter their own digest or
the evidence identity. Signatures are raw64 low-S over the digest, except for
the separately specified recoverable wallet/EIP-712 signatures.

Account/operator identities on public protobuf APIs are canonical lowercase
`trueopen` Bech32 strings. Canonical hashing decodes them to raw20. Private Node
stores and ordered keys use validated raw address bytes; they must not persist
the presentation string or copy public DTOs as an implicit storage codec.
Hash32 is raw32 in native protobuf and storage, and descriptor-annotated `0x`
plus 64 lowercase hex in REST. The delegated EVM key address is raw20 bytes,
not a Bech32 account. Amounts use `shared.v1.Amount` with canonical unsigned
decimal atomic units; checked integer arithmetic is mandatory.

## Randomness, ordering and sticky context

The VRF input binds `chain_id, epoch, epoch_seed, session_id, order_sequence`.
The epoch is derived from the signed `earliest_submit_height`; reference height
is exactly that epoch's start. Use the registered Builder key for that epoch.
The ELL2 suite produces an 80-byte proof and 64-byte beta. Its dispatch-only
reduction is `SHA256("TRUEOPEN_DISPATCH_RANDOMNESS_V1" || 0x00 || beta)`.
This suite reduction is independent from the beacon reduction.

The draw hash is `H_FIELDS_V1("TRUEOPEN_WEIGHTED_DRAW_V1", chain_id,
"WORKER_DISPATCH", r, counter)`. Counter starts at zero, increments on every
hash attempt and is never reset between selections. Weights come from the
complete qualified pool in slot order, with checked uint64 sum and bounded
unbiased rejection sampling. Draw without replacement until the pool is empty.
Task content, a pool commitment and an availability roster do not reseed this
draw. Verifier selection retains its separately registered beacon projection.

Availability rosters only filter this order. Each round binds its own signed
root and roster; cursor and skip count continue across rounds. A refresh never
rescans earlier ranks. Sticky promotion is decided once using the first-round
roster and the pre-admission chain snapshot retained in DispatchRecordState;
later rosters only filter. Sticky age is max(0, earliest_submit_height -
sticky_anchor_height); underflow remains in the window for pipelined orders.
A sticky candidate that rejects or times out does not
restart the draw. Only rejects/timeouts consume the skip limit.

Keeper admission verifies signatures, VRF, reference height, winner eligibility,
ticket/record consistency, deadlines, sequence and funds. It does not recompute
the whole weighted order; objective challenges do that using frozen epoch
weight inputs, the saved sticky snapshot and the first-round roster.

Recording permits height == order_expire_height. Preflight permits an order at
most one block ahead of the observed head and does not wait for that order's
earliest_submit_height before dispatch. Epoch zero, an unavailable committed
epoch-start beacon, and a not-yet-effective snapshot return the retryable
NEXUS_INGRESS_DISPATCH_NOT_READY with OpenTaskResponse.dispatch_available_height;
do not switch Builder. Once the snapshot activates, the same epoch is usable.
If dispatch_available_height exceeds the order's order_expire_height, do not
retry the unchanged order: rebuild and re-sign the same unconsumed sequence with
an expiry covering the retry height and fresh preflight context (including
earliest_submit_height and the current BuilderSet) when retrying, without
triggering takeover. Equality alone does not require a later expiry because
recording permits height == order_expire_height.
An empty roster or exhausted skip limit uses NO_CAPACITY instead.
An order referencing a superseded BuilderSet uses NEXUS_INGRESS_BUILDER_SET_STALE;
query the latest set and re-sign the same sequence without triggering takeover.

Binding/takeover errors carry typed OpenTaskResponse details: bound_builder,
task_id and, when pending, takeover_activation_height. Output group authority is
chain-recorded membership, independent of replica arrival. Bound the replica
wait, then return NEXUS_OUTPUT_REPLICA_NOT_READY and retry/fall back to
FetchTaskData(OUTPUT), not SESSION_UNBOUND. Stale-attempt errors cover ongoing
subscriptions and old-ticket uploads; recording rejection and an unusable stream
terminate that attempt explicitly. The dispatching Builder authenticates a
recorded upload against its local recorded attempt; group members use chain Task
authority. Chunk/Fin already sign the ticket, so no extra relay envelope is added.

## Funds, delayed actions and takeover

One escrow path funds orders from session balance. Admission freezes max_fee
from balance minus frozen funds, without subtracting a pending withdrawal.
Settlement/refund releases the remainder back to the session. Deposits and
withdrawal/CLOSE require the owner wallet; delegated keys cannot move funds.
Builder preflight additionally subtracts pending withdrawals and local inflight
reservations. Delegated cap preflight requires spent + this Builder/session
delegated inflight max_fee + the new max_fee <= nonzero cap; wallet inflight
orders do not consume delegated cap. CLOSE stops new dispatch and waits for admitted tasks to finish;
it may replace an AMOUNT request. Maturity transfers only currently available
funds. Lifecycle expiry uses the same delayed CLOSE/refund path.

Worker bond against the order: with Hub `ServiceParamsV1`
`worker_bond_order_value_multiple` (field 29) at k > 0, a Worker may be the
recorded winner of an order only when its bond in force (the effective active
bond of the current epoch, the bond the tier floor reads) is at least k times the
order's `order_value` (`worker_max + verify_max`). The product is taken without
overflow; one that does not fit in a uint64 exceeds every bond. A record naming
any other winner is refused as winner ineligible with reason BOND_INSUFFICIENT.
The rule holds in both admission modes, so while k > 0 a Worker with no bond
serves no order; Verifier duties are not affected. A Worker refuses such an offer
with `LIABILITY_EXHAUSTED`: the chain checks the claim at record height, and a
bond in force below k times the order value makes it hold (a Worker with no
bond row has a bond of zero). The dispatch Builder offers no ticket to such a
member: its ticket times out unsent, and the chain does not count a TIMEOUT
attempt of a member whose bond in force is below k times the order value as a
reject. An omission challenge for such a member fails, since it could not take
the duty. Zero leaves the rule off and is the default; the upgrade
`v0.6.9-worker-bond-multiple` writes the design value 400.

Key rotation, CLEAR, restrictive cap/expiry changes and CancelOrder register
pending changes. Same-key nonrestrictive renewal can apply immediately. Preserve
cumulative spent across all key changes. At the delayed height, cancellation of
an already consumed sequence is void. RBF remains a local Builder operation:
acceptance locks that order version; a replacement must return an explicit
accepted-or-locked outcome. Return and query effective heights for SDK key use.

A takeover entry registers a candidate but creates no Task, consumes no sequence,
freezes no funds and does not change sticky history. EndBlock activates it after
the registration-based delay only while the sequence remains unconsumed. An
expired takeover order does not consume its sequence: emit ORDER_EXPIRED and
re-sign that sequence to the newly bound Builder. Later orders received by the
former Builder use takeover instead of a blanket rejection. An
accepted dispatch, effective cancellation or session closure atomically clears
the pending takeover. A second pending candidate is rejected. The two domains
`TRUEOPEN_DISPATCH_RECORD_ENTRY_V1` and `TRUEOPEN_TAKEOVER_ENTRY_V1` are separate;
takeover identity includes the candidate operator and binding generation.

## Compensation, evidence and retention

`nexus.v1.BuilderSyncService.Sync` replicates round, input chunk, attempt, record
and admitted order items using existing typed business messages. The sender signs
`H_FIELDS_V1("TRUEOPEN_NEXUS_BUILDER_SYNC_V1", chain_id, raw20(sender), canonical batch)`;
the batch also binds receiver, Session/order and immutable BuilderSet. Repeated
items preserve order, oneof tags are proto field numbers, and optionals preserve
presence. Nested business signatures remain payload. Protobuf field ordering and
explicit defaults do not change the digest. Requests are at most 1 MiB, with at
most 128 items and 128 output chunks; receivers durably acknowledge consecutive
items and the Worker's independent output sequence. Orders and winner output
replicas become available only after chain admission. Receiver membership,
accepted authority, business proofs and durable replay/conflict checks remain
consumer obligations; a valid transport signature does not assert those facts.
Each round item carries the tickets' `bound_change_height`. Receivers retain it
under `(task_id, bound_change_height, vrf_epoch, dispatch_round)` before the first
ticket arrives and require every associated ticket to match that full scope,
including across batches. A takeover or return to the same Builder starts a new
binding generation even when epoch, round number, root and roster are identical.
Never infer that generation from a later ticket or the live Session binding.
Validate raw request bytes before generated decoding can discard unknown or
duplicate fields. The shared verifier accepts raw bytes for this reason, so Sync
accepts binary protobuf only; JSON or other transcoded requests are rejected.
An item at an already applied sequence is an exact duplicate iff its canonical
item projection, the REPEATED_V1 element the batch signature commits to and
`dispatch.BuilderSyncItemCanonicalBytes` returns, is byte-equal to the applied
item's; otherwise it conflicts and is refused. Nested business signatures are
part of that projection; protobuf encoding is never compared. A receiver may
retain SHA-256 of those bytes as a local key, which is not a protocol identity.

Sync transport uses the current ACTIVE Builder key. After activation, reject old
transport signatures and re-sign retransmission batches with the new current key;
only the SyncRequest signature is renewed. Inner business messages, including
DispatchResultHeaderV1, keep their original signed bytes and select
current/previous by their own signed nonce; previous dispatch material must
belong to an order before retirement. Retained
authenticated or chain-accepted facts remain owned by the stable operator. No
mandatory drain, activation gate or unbounded service-key history is introduced.

Dispatch input chunks start at index 0 with positive count. Size/hash/count must
agree across chunks; reassemble in index order and verify whole-input size and
SHA-256 before use. `GetTaskEventsResponse` reports the Nexus lifecycle code set
documented on its schema, separate from Node protocol events. Its typed detail
carries takeover destinations/heights, recording Builder/task and dispatch
rejection facts for recovery without resending an order. TAKEOVER_VOIDED names
its cause: the recording Builder and recorded task, the candidate and activation
height of another takeover that registered first, the Builder the Session is
bound to, or nothing for cancellation/closure. RECORD_REJECTED always carries a
nonzero reject_code; its ticket is absent when none exists (a rejected takeover
entry, or an order whose record deadline passed before any Worker accepted). A
missed record deadline uses RECORD_LATE. Later sequences of the same Session
rejected together with an earlier entry use CONFLICT, never SEQUENCE_CONSUMED:
they were not consumed, and the client resends an order at the same sequence.
An order ahead of the next expected sequence is SEQUENCE_NOT_NEXT, also unconsumed
and resent at the same sequence; only SEQUENCE_CONSUMED retires a sequence.
New keepalive probes use odd values from Builder and even values from Cortex;
echoes retain the peer's value, including its parity.

Claims are keyed by (session_id, order_sequence), with a derived ByTicket index
for replay, Query and rebuttal. A recorded winner cannot claim; winner-ineligible
markers exclude failures attributable to the Worker. A claim requires a retained
StreamState, not a terminal summary alone. For CLOSED, max(order ESH, ticket
bound_change_height) must be below closed_height. Its sequence must be below
next_expected_sequence + max_pending_per_session, with checked addition.
Lifecycle checks read the Session's fixed parameter version.

`DispatchParamsV1.unbonding_claim_exclusion_height` (33) and the pair
`worker_claim_window_blocks` (34) and `max_worker_claims_per_window` (35) are read
from the current parameters, not from the Session's version. A record refused at or
above the first height because of its winner's own unbonding leaves a winner-ineligible
marker with reason UNBONDING. That is: the winner is unbonding its whole bond, has a
pause for an outstanding unbonding, or its bond is below the minimum stake, the task
liability, the tier floor or the order value multiple and would meet it together with
the amount it is unbonding. That marker is not a fault. A tombstoned winner keeps the
reason TOMBSTONED. From the same height on, a record past its deadline, or past the
expiry of its accept, leaves no marker of any reason and no fault, and the ticket keeps
its claim. Where such a record would have left a marker, it is refused with
RECORD_LATE. Any other refusal that comes before the check of the
deadline keeps its own code, also for a record past its deadline: for example
WINNER_NOT_ELIGIBLE for a winner without an active service key. The pair limits how many claims one Worker
registers in any run of consecutive blocks of that length, whatever became of them,
except one whose row was replaced; a claim above the limit is refused with
COMPENSATION_CLAIM_LIMIT, is not consumed and may be sent again within its claim window.

Claims verify the Builder proof, acceptance and order hash without reconstructing
historical user/session-key authorization. PENDING or PAID blocks another ticket
at that sequence; DISMISSED may be replaced atomically, deleting the old ticket
and prune indexes. The old dismissed ticket then queries as NotFound. Exact
retained-ticket replay returns its original receipt without another payment.
PAID atomically sets OrderSequenceState.compensation_paid even when the account
pays zero. An absent sequence row is created as UNUSED; all later cancellation,
admission and settlement writers preserve the marker. Pruning the claim does
not clear it, so a fresh ticket cannot reopen the unique sequence allowance.

A successful rebuttal registers the first ACCEPTED or VOIDED ticket of each
represented round. DispatchRoundAcceptorState is keyed by (session_id,
order_sequence, builder_address, bound_change_height, vrf_epoch, dispatch_round).
Read the ticket's signed binding/epoch at claim time and write the record's
signed binding/epoch at rebuttal time, never live state or registration time.
New epoch or a takeover binding change, including returning to the same Builder,
restarts round numbering and the record; retries within that context continue
the existing rounds. VRF inputs are unchanged. Rebuild acceptor prune indexes
from registered_height + dispatch_record_retention_blocks on Genesis import.

The dispatching Builder or any current BuilderSet member may rebut using its
current ACTIVE service identity. Eligibility does not read a historical set
body; the signed dispatch record proves the rebuttal. Recorded-task challenge
responses retain their separate frozen Task Builders authorization.

Order expiry is bounded by `max_order_lifetime_blocks`, measured from the signed
`earliest_submit_height`, including takeover registration. V1 permits 1..7200
blocks. This is an admission ceiling, not an execution delay: an accepted Task
uses its own inference and verification clocks. BuilderSet notice must be strictly greater
than the maximum of this lifetime and twice the record deadline across current
and still-referenced policies. Unreferenced epoch bodies retain at least the
larger of the old-material proof interval and 7201 blocks, covering every
admitted expiry, including a late takeover. Recording
still requires the actual height not to exceed the signed expiry.

`accept_expiry_blocks` and `worker_record_window_blocks` bound how long an accept
is good for. The Session freezes both. With both zero an accept is good until the
record deadline, `max(earliest_submit_height, bound_change_height) +
record_deadline_blocks`, and only Task Builders record it. With both positive:

- The Worker signs `accept_height`, the committed height it read. The accept
  expires at `min(accept_height + accept_expiry_blocks, record deadline)`. The
  Task Builder records it no later than that height.
- After that height and up to `min(accept expiry + worker_record_window_blocks,
  record deadline, order_expire_height)`, the accepted Worker may record the order
  itself.
- An accept without `accept_height` in such a Session is still recorded by the
  Task Builder until the record deadline, as before, so an earlier Worker loses
  nothing. The Worker cannot record it itself.
- `accept_height` may not exceed the height of the block that records it. In a
  Session with both parameters zero an accept that carries it is rejected.
- The sum of the two parameters is at most `record_deadline_blocks`.

Recording by the Worker (`MsgRecordOwnDispatch`):

- Confirmation. A Builder that takes an accept sends the winner the signed
  `DispatchRecordV1` it submits, as `DispatchStreamFrameV1.dispatch_record`, as
  soon as it has stored it and before it waits for the chain. It sends it only on
  a stream whose request carried `Trueopen-Dispatch-Record-Notice: 1`, and
  announces with the same response header that it will. The bytes are the ones it
  submits; after a reconnect it sends them again unchanged.
- When to sign `accept_height`. The Worker sets it only once the response of the
  stream the accept goes out on has carried `Trueopen-Dispatch-Record-Notice: 1`.
  Until it has read that response header it treats the Builder as one without
  support, also for an accept queued before the stream was bound: it leaves
  `accept_height` unset and delivers nothing before the order is recorded. A
  Builder pinned to an earlier contract does not know the field, and an accept
  that carries it fails its signature check there.
- Before it starts, the Worker checks the whole record: every signature, the
  ticket hash, that it is the winner, the rounds, `bound_change_height` and the
  sticky fields, that `max(earliest_submit_height, bound_change_height)` is not
  above the height it reads, and that the signing key was active there. A record
  that fails is no confirmation.
- BuilderSet. The chain takes the retained BuilderSet the order names, checked
  against `builder_set_hash`, whether or not it is still in force. The recording
  Builder must be a member of it.
- Standing. What the Builder is at the recording height does not refuse the
  Worker. The chain keeps, per Builder, the heights at whose end it was outside
  the BuilderSet in force, had no active service key, or had a compensation
  account below `builder_compensation_account_min_balance`
  (`GatewayStandingState`, `QueryGatewayStanding`). `accept_height` must be
  outside all of them. A Worker reads the same before it accepts. The chain
  starts to keep them when `worker_record_window_blocks` is first set and does not
  stop when governance clears it, because a Session keeps the value it was created
  with. The balance is compared with the parameters in force. A Builder without a
  row is refused; the Worker then waits for the record before it delivers.
- After it has confirmed, a Builder offers the order to another Worker only when
  the first can no longer record it: the last height above has passed, the Session
  is bound to another Builder, the order was cancelled or its sequence is used.
- A `CONFLICT` answer whose stored record has the Worker's own ticket hash and
  names it the winner means the order is recorded.

`accept_height` is framed in the signing projection after
`service_authorization_nonce`, and only when it is set. An encoded zero is
rejected. Neither party states the expiry itself: it follows from the parameter.

`DispatchParamsV1.full_walk_height` (H) selects how the rounds of an order walk the
drawn order. H is compared with the signed `earliest_submit_height`, so the chain,
the Task Builder and the Workers derive the same answer at any time:

| `DispatchRecordV1.walk_rule` | Written by | Accepted while H is zero or above the start height | Accepted from H on |
|---|---|---|---|
| 0 (unset) | a Task Builder that does not know the field | yes | no |
| 1 | a Task Builder that knows the field, earlier walk | yes | no |
| 2 | a Task Builder that knows the field, full walk | no | yes |

- A record under another rule is rejected alone. It is no fault of its Builder and
  brings no penalty, but the order is not recorded.
- Earlier walk: each round continues after the last rank of the round before it.
- Full walk: each round starts at rank 0 and passes over the members the order
  already asked. Ranks rise within a round, and no rank occurs twice in a record. A
  VOIDED or REVOKED attempt counts against `max_skips` and ends its round.
- A draw challenge accounts for every rank from 0 in the last round of an order from
  H on. Its earlier rounds are judged as before, because an order sent again may
  have had them before H.
- Rounds under a pass (admission without a bond) keep their own rules.
- Record admission, challenges and Workers read the current value of H, never the
  one a Session froze: a Session opened before H was set would otherwise keep the
  earlier rule for its whole life.
- H is set to at least the notice ahead of the current height. Once H is the notice
  or less ahead, it can no longer be moved or cleared. The notice is a constant of
  the chain, 28800 blocks. A genesis may set any H.
- Before H is set, the latest record of every current Task Builder should carry
  `walk_rule` 1. A Task Builder that has not been upgraded by H has its records
  rejected and owes its Workers the dispatch compensation.

`walk_rule` is framed in the signing projection after
`service_authorization_nonce`, and only when it is set. An encoded zero is rejected.

### Graded gateway penalties

A proven draw deviation, double dispatch or input mismatch leads to a penalty when the
height of its kind in `StakebookParamsV1` (30, 29, 31) is set and the order's signed
`earliest_submit_height` is at or above it. Otherwise the earlier rule applies.

- Outside genesis a height is set, or moved, to at least 28800 blocks ahead of the
  current one. It can be cleared at any time, with immediate effect; faults that are
  already pending stay until they are cancelled one by one. The draw height is not below
  `full_walk_height`, and zero while that is.
- Once proven, the gateway dispatches nothing. After `gateway_fault_delay_blocks` the
  fault is executed, unless governance or the review authority cancelled or held it.
- Several pending faults make one penalty. The stake is taken once, when the first
  fault that is neither cancelled nor held falls due. Each fault takes back the
  emission of its own order, and of the renewals that count on it, when it falls due.
- The coins taken first pay the GPU nodes that claimed unpaid work, in proportion when
  they do not suffice, and the rest goes to the security fund. This waits until every
  fault of the penalty was executed or cancelled. Payments never exceed the coins taken.
- After the first penalty the operator resumes with `MsgResumeGatewayDispatch`, not
  before the end of the epoch that contains the height ten blocks after the proof. Only
  an order with an `earliest_submit_height` above the resumed height plus one can lead to
  the next penalty, which takes the rest and is final.
- Pending faults have no limit in number.

`ProtocolRotationWindowHardLimitsV1` freezes record/claim/rebuttal/challenge/
response maxima at 600/7200/1800/7200/1800 blocks. The complete proof interval
is 9601 blocks. At a nominal 0.5-second block these allow five-minute recording,
one-hour claim/challenge windows and fifteen-minute responses. They do not
schedule off-chain work: order admission, GPU first output and local fallback
must not wait for a block confirmation or any of these windows to expire.
Successful stages advance when their conditions are met; proof windows retain
their required finality and cleanup barriers. Existing live networks require
a coordinated protocol upgrade to change these immutable limits.

Recording, claims, exclusion receipts and takeover timing use the Session's
fixed policy. `QuerySessionResponse` returns that parameter body and version so
clients can recover it after governance changes. New Task execution policy is
frozen when that Task is created. A compacted Session has no live dispatch
challenge window and cannot be reinterpreted under current parameters.

`task.v1.Query/TaskFrozenParams` is the matching read for a Task. It returns the
`TaskParamsV1` body and version the Task bound when it was accepted, which can
differ from both current parameters and the Session's frozen version. Clients
use it to price a challenge round exactly: the lock is
`challenge_open_bond + floor(floor(floor(tokens * price_bid / 1e6) *
verify_ratio_bps_snapshot / 10000) / selected_verifier_count) *
challenge_verifier_count`, where `tokens` is round 1's `generated_token_count`,
`price_bid` and `verify_ratio_bps_snapshot` come from the Task budget, and the
three parameter inputs come from this query. A Task that is active or terminal
but not yet compacted is readable (version 0 is valid), including while
compaction is still in progress. The final compaction step releases the binding
together with the Task, so a compacted or unknown Task is NotFound and the terminal summary carries no
parameters. A live Task without a binding, or a bound version whose body is
missing, is Internal; the query never answers with current parameters. A
non-canonical `task_id` is InvalidArgument. The query is read-only and adds no
state.

All five dispatch challenge kinds have positive gas caps. Record retention
exceeds the sum of the hard claim, rebuttal, challenge and response windows.
Automatic compensation exclusions report `dismissal_reason`, including
COMPENSATION_RECORD_PRUNED; their attempt outcome is UNSPECIFIED. An explicit
signed rebuttal retains its proven attempt outcome.

The Session history retention must cover the record deadline plus the larger
of (claim + rebuttal) and (dispatch challenge + response), and compaction waits
for all consumers to finish. Closed
history folds sequences below final next into its original root and counts;
then it visits through final next + max_pending_per_session, deleting UNUSED
paid markers and gaps without adding them to the root or counts. The full
cursor range survives Genesis. A retained PAID claim requires its paid sequence
row only while the Stream exists and the cursor has not passed that sequence.
After the row, Stream or summary is compacted, the PAID claim remains an
independent receipt until its own prune index expires; new claims are no longer
admissible. Session IDs are never reused.

Payment follows a rebuttal window; penalties and compensation are capped by the
Builder balance and create no debt. Phase 1 accepts two explicit admission
risks: a cooperating Builder may fabricate claims without a user signature,
and a skipped GPU may sign late and win the unique allowance while no Builder
can rebut, excluding the actual acceptor. Reassess these before opening Builder
or GPU admission. There is no compensation-account withdrawal message.

An upheld dispatch fault uses the first upheld challenge_id in its objective
scope as fault_id. The scope excludes the challenger, so a second reporter
cannot collect or penalize again. Rebuild the private upheld-scope index from
challenge primaries; it does not introduce a public hash domain. In one atomic
fault application, pay any entitled omission victim first, capped at worker_max
and the account balance, then pay the independently configured penalty from
the remaining balance to Treasury. Count the actual compensation in total_paid
and actual penalty in total_penalized. Fault compensated_amount and penalty_amount
record those actual payments; fault unfilled_amount is only the penalty shortfall.
Task event 137 (EventBuilderDispatchFaultRecorded) carries the same three amounts,
so a Builder or Worker can account for the fault without querying its state.

`DispatchParamsV1.max_omission_penalties_per_order` (36) and
`max_omission_compensations_per_order` (37) limit what the upheld OMISSION challenges
against one order add up to, over all its members and rounds. Zero is no limit. The
penalty of a challenge is at most the first limit times the OMISSION penalty, less the
penalties already taken for the order; its compensation is at most the second limit
times worker_max, less the compensations already paid for the order. The amounts in
fact paid count, so what the account could not cover for one Worker is left for the
next. The two limits do not affect each other: a challenge without an entitled victim
uses none of the compensation. Challenges are served in the order the chain executes
them. One that finds nothing left is upheld and recorded like any other, with zero
amounts, and is no fault of the challenger. unfilled_amount leaves out the part above
the limit, and event 137 sets penalty_capped or compensation_capped. The parameters
are those frozen for the task, like the penalty itself.

An omission proof using a newer signed handraise_root must also supply
bound_handraise_root, the signed preimage of the round's committed root. Verify
both against the same chain/Builder, require the bound preimage's digest to match
the retained commitment, then compare (root_height, root_version) lexicographically.
The newer root requires checked root_height + 2 <= retained earliest_submit_height;
this excludes roots signed after dispatch when a one-block-ahead order is allowed. When
the evidence root itself matches the commitment, the bound preimage is optional;
if supplied, it must still match. A digest alone cannot establish root freshness.

Four recorded-task challenges use retained records. Double dispatch can be
proved from a signed record before admission. Each challenge kind has its own
scope/deduplication key, gas cap and bounded response. Reject proofs select
current/previous by signed nonce; previous requires an order before retirement.
Honest defense does not depend on a Worker's voluntary drain before rotation.
Preserve record/winner exclusion facts until claim
windows close and all pending claims finish. Pruned records must never be
interpreted as unrecorded tasks. Parameter updates must not reopen pruned claims.

Builder objective evidence retains exact serialized typed business messages and
uses strict decoding before any generated decoder discards unknown/duplicate
fields. Only OPEN_VERIFY and VERIFIER_ASSIGNMENT_NOTIFY are active signed
message kinds. Their shared signed binding supplies chain, stable Builder and
authorization nonce. A revoked current key may prove old facts within its admissibility windows;
it never authorizes live traffic. Pending keys cannot verify or authorize work. Proof verification
does not replace Keeper Task authority, stage, admissibility or finality checks.

Output Chunk and Fin signing projections bind dispatch_ticket_hash in addition
to chain and task hash. Every frame's ticket must match its stream header.
Worker output-equivocation evidence reconstructs the ticket from the accepted
InferReceiptV3, never from a caller's attempt copy. An old attempt's genuine frame
cannot incriminate a later attempt by the same Worker on the same signed order.

SignedHandraiseRootV1, DispatchTicketV1 and DispatchRecordV1 sign their Builder
service_authorization_nonce. DispatchRecordState freezes the record nonce and
bound_change_height. Ticket promotion is not a second
fact: sticky_applied exists only on the record and remains true if the promoted
Worker rejects and another Worker wins. Existing Cortex accept/reject nonces
and typed BuilderMessageBinding nonces remain signed and select current/previous
proof authority, separately from current-only online authentication.
Shared proof verification, roster commitments and challenge identities live in
dispatch/. The unused extra dispatch-pool commitment is removed.

## Delayed key cutover

MsgRotateServiceKey registers one PendingServiceKeyRotationState per role/operator,
checks the new key's PoP and reserves its address. Registration in epoch E fixes
effective_height to EpochStartHeight(E+2), even on the last block of E. Install
all due bindings atomically before business transactions at that height; material
counts or ordinary queue budgets cannot postpone activation. The old binding
remains current until then, and a pending key has no live or proof permissions.
Event 145 announces registration; the rotated event announces actual activation.

CortexNodeState, BuilderState and CurrentServiceKeyViewV1 retain exactly one
previous_service_pubkey / previous_service_authorization_nonce /
previous_retired_height, with paired presence. The public key is raw33 Base64 at
the API boundary; previous has no online reverse-address index or live rights.
Activation saves old current as previous, installs the pending key and advances
the nonce. Genesis exports these fields and pending primaries, validates their
presence/nonces/heights, and rebuilds activation/address indexes from primaries.

Another registration requires height >= previous_retired_height + interval and
no evidence responsibility still bound to the previous nonce. Reuse existing
ServiceKeyResponsibilityState accounting; current group duties and liability do
not block registration. The interval is checked integer arithmetic over protocol
hard limits, never mutable current governance values:

```
1 + record_deadline_blocks_hard_limit
  + max(claim_window_hard_limit + rebuttal_hard_limit,
        challenge_window_hard_limit + response_hard_limit)
```

It protects previous before another registration; it never computes E+2.
Network hard-limit values require release calibration; examples are not defaults.
The shared implementation separates ServiceKeyRotationHeight,
ServiceKeyRotationInterval and CanRegisterServiceKeyRotation.

Ticket, record, root, accept and reject proofs select current/previous by their
own signed nonce. Previous uses a strict previous_retired_height cutoff; an
explicitly emergency-revoked current key uses revoked_height. On rotation,
clip the previous retirement height to min(activation, revoked_height), then
clear current revoked_height. Only explicit revoke writes that optional field;
terminal-state revocation alone does not invent a height. Query and Genesis
preserve its presence, and a present value requires current REVOKED status.
Activation also records in previous_key_revoked how the saved generation ended.

Ticket-related proofs compare max(order earliest_submit_height, signed ticket
bound_change_height) with that key cutoff. Roots instead compare their own
root_height, regardless of any caller's order context. This prevents a leaked
old key from reopening windows by moving only the binding height forward.
VerifyDispatchProof derives the binding height from actual tickets. Record,
accept and reject callers supply TicketBoundChangeHeight from the verified
ticket, immutable accepted state or frozen claim, alongside OrderEarliestSubmitHeight.
A record's own signed binding field cannot replace its ticket/claim context.
Missing required context fails closed for height-bounded proofs. Business validation
still checks order/root values, scope and admissibility windows. Unknown
generations and the cutoff block itself are rejected.

Claim registration freezes original earliest_submit_height (field 17) and ticket
bound_change_height (field 18). The first is positive and below claimed_height;
both remain unchanged through replay, resolution, Query and Genesis. Record and
optional reject rebuttals use their maximum against each signer's own cutoff,
including unrecorded orders. Another ticket's accepted record, a later live
Session anchor or a height inferred from a window cannot replace these facts.
No signed field or signature domain changes.

Submitter identity and material verification are separate: first recording uses
a current submitter, while its eligible pre-cutover ticket/record/accept material
may verify with previous. Typed Builder objective evidence additionally binds the
existing Task responsibility nonce and admissibility window.

DispatchResultHeaderV1, DispatchInputResponseV1, DispatchRevokeV1 and
RecordResultNoticeV1 are retained business messages and follow the same rule.
Each carries a positive signed service_authorization_nonce; its associated order
is the winner ticket's order for a result header and the order of
dispatch_ticket_hash for the other three. The nonce may not be older than that
ticket's nonce: rotation only advances the nonce and the Builder never signs
these messages before their ticket, so a retired key cannot sign for a ticket
issued under a newer one. The Builder signs every new message with its current
key. Retained and relayed copies keep their original signed bytes across
reconnect and cutover and are never re-signed; a group member relays another
Builder's header unchanged. An emergency-revoked current key verifies only
retained proofs whose original context is below its revoked_height, using the
same ticket-bound maximum as previous.

Verify a header with VerifyDispatchProof, whose signer is the winner ticket's
Builder, and the other three with VerifyTicketBoundDispatchProof and the ticket
whose digest equals dispatch_ticket_hash. The caller supplies
OrderEarliestSubmitHeight from that ticket's order. Verifying a
DispatchResultHeaderV1 authenticates only its signer; it does not verify the
embedded winner ticket or accept. Members resuming output and the SDK verify the
ticket and the accept separately before trusting who won.

Online authentication stays current-only: DispatchStreamBindingV1, requests
(roster requests and SDK envelopes) and BuilderSyncService transport require the
current ACTIVE key. Verify a binding with VerifyDispatchStreamBinding.

A binding is checked once per connection, so when the Cortex key that
authenticated it is no longer that Cortex's current ACTIVE key, the receiving
Builder closes the established DispatchStream as soon as it observes this. That
applies to emergency revocation and also to Cortex rotation activation, because
the binding itself is current-only; after rotation the Cortex reconnects with a
fresh binding under its new current key.

Symmetrically, when the Builder's current key is no longer ACTIVE because it was
revoked, the Cortex closes the DispatchStream with that Builder as soon as it
observes this and accepts no further live messages from it until the Builder has
a current ACTIVE key again. Copies the Cortex already holds stay valid as proofs.
A Builder rotation activation does not require closing the stream: retained
messages carry their own nonce and the Builder signs new messages with its new
current key.

BuilderSyncService.Sync is unary and verifies every request, so the receiver
refuses the next request signed by a key that is no longer ACTIVE; no sync
authentication outlives a request. Neither a revoked Builder key nor a revoked
Cortex key authorizes live traffic.

Pending rotation is local admission only: Builder declines the Cortex's new
offers with admitted=false and SERVICE_KEY_ROTATION_PENDING. A pending Builder
declines all new orders, next sequences, failed same-sequence retries, takeover
requests and new Sessions with NEXUS_INGRESS_BUILDER_KEY_ROTATING plus
OpenTaskResponse.service_key_rotation_effective_height. Existing-order replay
continues, and the old current key still signs fresh roots for later rounds of
already dispatched work. Cortex rejects pending-Builder tickets whose order
ESH is at least activation H. SDK routes new work as NO_CAPACITY, skips pending
targets and waits until the earliest H if all candidates are pending; existing
work continues at its original Builder, with recorded-group recovery as fallback.
Keeper does not reject Sessions, takeover bindings or Worker/Verifier duty merely
because rotation is pending. Do not reserve next-nonce Task responsibilities,
add material counters, freeze material cutoffs or add activation/drain gates.

Emergency revoke immediately stops live permission, cancels pending/address
reservations and preserves required proof identities. It bypasses E+2 and the
registration interval, but does not install a replacement key. Later rotation
still follows registration rules. Builder and Validator VRF keys retain their
separate next-epoch schedule and VRF audit history.

Roster request signatures bind chain_id and the target builder_operator. Input
requests bind dispatch_accept_digest as well as the ticket. The revoke reason
registry is closed to RBF. A Builder sends a revoke only for a ticket it has
not taken an accept of: when the user replaced the order, and when the accept
of a ticket whose offer carried inline input reached it after the ticket timed
out (see "Inline offer input", Late accept). Chunk cumulative_generated_tokens is non-decreasing
within an attempt and is used only for the pre-record forwarding cap. Public
per-entry rejection codes include all order-validation failures and duplicate
challenge scopes. Record admission requires order_sequence to equal the
session's next_expected_sequence with its OrderSequenceState absent, UNUSED or
CANCEL_PENDING. A sequence ahead of next expected is SEQUENCE_NOT_NEXT: it was
not consumed, and the client resends the same sequence after the earlier ones
are recorded. A sequence behind next expected, or one holding a record or
another non-cancellable state, is SEQUENCE_CONSUMED and must never be reused. A
takeover entry follows the same order: one whose order_sequence is ahead of
next_expected_sequence is SEQUENCE_NOT_NEXT, consumes nothing and may be resent
at the same sequence after the earlier ones are recorded, while
TAKEOVER_SEQUENCE_CONSUMED keeps meaning the sequence is behind next expected or
already taken. Verifier value-evidence closure uses deadline kind 14 and a
persisted verifier_value_evidence_window_closed_height before round
finalization; its close index rebuilds when close is present and closed is
absent. Double-dispatch windows use the signed record's bound_change_height,
never mutable session state.

Offer-stage input read: a `DispatchInputRequestV1` whose
`dispatch_accept_digest` is 32 zero bytes (ZERO32) asks for the order's input
before the ticket is answered. No accept digest is ZERO32, so the two kinds of
request never collide; the signing projection, domain, service key and nonce
rules are those of every input request. A Builder serves it only for the
ticket it has out to the signing Cortex (the signer is the ticket's target, the
request's `task_id` is the ticket's, the ticket is unanswered and the Builder's
clock is before `accept_deadline_ms`), only for an `IMAGE_GENERATION`,
`VIDEO_GENERATION` or `SPEECH_GENERATION` order whose `input_size_bytes` is
within its local offer-stage bound, and at most three times per ticket. It
answers with the same signed `DispatchInputResponseV1` chunks as after an
accept; anything else it refuses without answering, and a Cortex treats no
answer as no read. The Worker checks the bytes against the ticket's
`input_hash` and `input_size_bytes`, then builds the order's full request
with its own input rules and its step checker's. When there is none, or the
bytes are not the order's input, it rejects the ticket with `INVALID_TICKET`;
otherwise it accepts, and may use the bytes read as the accepted input. A read
or check that does not finish within the accept window changes nothing: the
Worker answers as it would without it. The read must therefore fit in the
window the Builder gives (RTT plus the network's accept margin): a margin of a
few seconds covers the registered inputs (a 3,000,000-byte reference PNG is
about 4 MB of JSON). `INVALID_TICKET` is the dispatch Builder's fault and is
counted against no Worker, on chain or by a Builder, with one exception under
the V1 protocol: the refusal of a probe order (`MsgReportProbeRefusal`, C5).
The chain counts a Worker's `INVALID_TICKET` only when all of these hold.
Once `probe_refusal_threshold` counted refusals lie inside
`probe_refusal_window_blocks`, that refusal and every further one inside the
window each book one late submission in the 7-day late ledger (the first
`anchor_timeout_free_count` entries are free, later ones slash
`anchor_timeout_slash_bps` of the bond); at most 3 refusal slashes are taken
inside one window, and every later refusal in it pauses the Worker's dispatch,
without touching its bond, until the oldest of those slashes leaves the
window. The conditions: the Worker signed the
reject of a round 0, rank 0 ticket that the Builder signed for the order; the
chain itself would have admitted the order at its issue height
(`earliest_submit_height`): its signature and the owner's or session key's
authority, the session status, the BuilderSet in force, the order lifetime and
expiry, the model profile and amounts, a session bound to that Builder whose
`bound_change_height` is the ticket's, and an issue height at least
`record_deadline_blocks` after the session's last binding or session key
change; the task has no dispatch record; the Worker had a standing handraise
to that Builder covering the issue height, the order's model and a free slot;
no infrastructure outage was in force; the probe was committed under a probe
root before it was issued; at the report height the order's BuilderSet is
still in force and a session key that signed it does not expire before
`earliest_submit_height + record_deadline_blocks`; and the report reaches the
chain within `record_deadline_blocks` of the issue height. Every other `INVALID_TICKET`,
and every `NO_CAPACITY`, `PROFILE_UNAVAILABLE`, `LIABILITY_EXHAUSTED` or
`EXPIRED`, counts against no Worker. Once
`input_refusal_limit` Workers (a Builder-local setting, 2 by default) that read
an order's input, or were sent it with the offer, refused it `INVALID_TICKET`, the Builder ends the order without
a winner: its rules and the Workers' disagree. Nothing reaches the chain, the
order's funds stay unreserved and the order's sequence is not consumed. The
Worker sees the input of an order it is offered a little earlier than one it
wins; it sees no input of an order it is not offered.
`task/dispatch_offer_input_read_v1.json` publishes a signed offer-stage request,
the Builder's serving rules and the Worker's answers.

Inline offer input: `DispatchOfferV1.inline_input` (field 3) lets a Builder send
the input of an order with the offer, so the Worker starts without the input
request and response that otherwise follow its accept, or for an image, video
or speech order precede it. The field is not
part of any signing preimage: the ticket, the order, the accept, the reject and
the dispatch record are the bytes they were. It is optional on both sides and
off unless both opt in.

- Negotiation. `DispatchOfferV1` is strictly decoded, and a decoder built
  before field 3 refuses the whole offer: the stream ends, the ticket times out
  and the Worker is counted a TIMEOUT. A Builder therefore sends `inline_input`
  only on a stream whose Cortex declared the capability when it opened it, in
  the HTTP request header `Trueopen-Dispatch-Inline-Input-Max-Bytes` of the
  `DispatchStream` call: a decimal byte count from 1 to 524288
  (`dispatch.InlineInputCapabilityHeader`, `ParseInlineInputCapability`). An
  absent, malformed, zero or larger value declares nothing. The declaration
  holds for that stream only and is made again on every reconnect. It is
  transport metadata outside every strictly decoded message, so a Builder that
  does not know the header ignores it. The stream binding and the standing
  handraise are signed and strictly decoded by the Builder and cannot carry it
  without breaking a Builder that was not upgraded.
- Bounds. `inline_input` is at most `dispatch.MaxInlineInputBytes` (524288),
  never more than the Cortex declared, and within the Builder's own setting. The
  recommended setting on both sides is `dispatch.RecommendedInlineInputMaxBytes`
  (262144). The frame bound does not change: an inline offer fits
  `MaxMessageBytes` like every other frame, and a Builder leaves the input out
  of an offer that would not. An offer without `inline_input` is byte for byte
  the offer of earlier releases.
- Order types. `TEXT_GENERATION` and `CHAT` orders carry it under the header
  above (`dispatch.InlineInputTaskType`). `IMAGE_GENERATION`,
  `VIDEO_GENERATION` and `SPEECH_GENERATION` orders carry it under a header of
  their own, see "Media orders" below. No other order carries it: a multimodal
  input keeps the offer-stage read above and the read after the accept.
- Media orders. A Cortex declares that it takes the inline input of an image,
  video or speech order in the HTTP request header
  `Trueopen-Dispatch-Inline-Media-Input-Max-Bytes` of the `DispatchStream` call
  (`dispatch.InlineMediaInputCapabilityHeader`,
  `ParseInlineMediaInputCapability`), written and read like the text header: a
  decimal byte count from 1 to 524288, and anything else declares nothing. The
  two headers are independent and a stream may carry either or both; the text
  header declares nothing for a media order (`dispatch.InlineOfferInputBound`).
  The recommended setting on both sides is
  `dispatch.RecommendedInlineMediaInputMaxBytes` (65536), set in
  `dispatch.inline_media_input_max_bytes`, which is 0, off, by default. The
  field carries the order's whole input as it is. A Builder leaves it out, and
  sends the offer of earlier releases, when the stream declared nothing for the
  order's type, when the input is empty, above the declared count or above its
  own bound, when the offer would not fit `MaxMessageBytes` or its retention
  bound, and when the input it read is not `input_size_bytes` long or does not
  hash to `input_hash`; it never refuses or moves an order for that. The Worker
  first checks the ticket and the order, then the bytes against
  `input_size_bytes` and `input_hash` (`dispatch.VerifyInlineOfferInput`), takes
  a slot, and applies to the bytes the input rules it applies to an offer-stage
  read, which it then does not send. Bytes that are not the order's input, or
  are no request of the model, are answered as after an offer-stage read:
  `INVALID_TICKET`, or under "Input attestation" as input that was not received.
  A check that does not finish within the accept window changes nothing. A Worker stores the input, the ticket and
  its accept before it starts the inference of a media order. A Worker that is
  sent media input it did not declare, above what it declared or of another
  order type drops the bytes, reads the input and does not reject for it. A late
  accept of a ticket whose offer carried input is answered as for a text order.
  Vectors: `testdata/v1/task/dispatch_offer_media_input_v1.json`.
- Worker. Before it takes a slot or signs anything, the Worker checks that the
  bytes are `signed_order.order.input_size_bytes` long and hash (SHA-256) to
  the ticket's and the order's `input_hash` (`dispatch.VerifyInlineOfferInput`);
  otherwise it rejects `INVALID_TICKET` and the bytes reach no engine. It then
  answers as for any offer. It puts its accept on the stream before it stores
  the input or starts the inference, and starts from the inline bytes only when
  the accept was written before `accept_deadline_ms` on its clock; otherwise it
  asks for the input as after any accept. A Worker does not use inline input it
  did not declare, above what it declared or of another order type: it handles
  such an offer as one without the field.
- Accept window. The input travels inside the accept window (RTT plus the
  Builder's margin), which does not grow with it: 262144 bytes take about 21 ms
  at 100 Mbps. A Builder whose margin cannot absorb its bound sets a smaller
  one.
- Late accept. A Builder that receives the accept of an inline ticket after the
  ticket timed out answers it with a `DispatchRevokeV1` of that ticket, signed
  as every revoke. Its `reason` is `RBF`, the only value of the closed registry,
  which here reads as "the Builder closed this ticket before it took an accept":
  the Worker stops the inference it started from the inline bytes, returns the
  slot and never claims on the ticket, exactly as for any revoke. A late accept
  of a ticket whose offer carried no input is answered with nothing, as before:
  that Worker holds no input and computes nothing.
- Late accept, what remains uncovered. The revoke is best effort. A Worker that
  started from inline bytes computes the order to the end, and holds its slot
  until the ticket's claim height, when no revoke reaches it: (a) the late
  accept arrives after the Builder no longer holds the order in memory (the
  order was recorded with another winner, or failed, and was dropped), so the
  Builder cannot tell the ticket was inline and answers nothing; (b) the Worker
  wrote the accept to the stream, the stream broke before the Builder read it,
  and the accept, expired by the reconnect, is not sent again, so the Builder
  never sees an accept to answer; (c) the accept was in time but the order can
  no longer be recorded, or the Builder's own key is revoked: that accept is
  kept as the Worker's proof and is not revoked. In each case the Worker's
  result is not delivered and nothing is charged; the cost is the Worker's
  compute for one order.
- Who sees a prompt. Without inline input a text prompt reaches only the Worker
  whose accept the Builder took. With it, the prompt reaches every Worker the
  order is offered to that declared the capability: normally the first
  candidate only; after an accept timeout or a reject, the next one as well.
  Each of them holds the plaintext whether or not it accepts. The offer of an
  order to a Worker was already visible to that Worker (ticket, order terms and
  `input_hash`); the input was not.
- Retention. A Builder keeps unacknowledged offers for replay. It bounds the
  inline input held this way per Cortex and in total, sends offers beyond the
  bound without input, and drops an inline offer from the retention once its
  accept deadline passed.

Session notice: `DispatchStreamFrameV1.session_notice` (25,
`DispatchSessionNoticeV1`) lets a Builder name the Sessions it may soon send
orders of, so that a Worker reads their state before the first order instead of
on it. It is a hint. It has no signature and no signing domain, enters no
digest, is never recorded and proves nothing; a lost notice costs one read. A
Worker checks the Session, its binding and every signature of an order exactly
as it would without it.

- Negotiation. A Cortex declares it in the HTTP request header
  `Trueopen-Session-Notice: 1` of the `DispatchStream` call
  (`dispatch.SessionNoticeCapabilityHeader`); any other value declares nothing.
  A Builder sends the frame only on a stream whose request carried it: a
  decoder built before the variant refuses the frame and the stream ends. Both
  sides keep it off (`dispatch.session_notice`, false by default) unless set.
- Shape. `session_ids` holds at most 32 (`dispatch.MaxSessionNoticeEntries`)
  session ids of 32 bytes, in strictly ascending byte order, so none twice
  (`dispatch.ValidateSessionNoticeIDs`). The rule is not part of the strict
  decode. A Builder checks its list before it sends it. A Cortex checks a
  notice it decoded and drops the whole notice when it fails: it keeps the list
  it had, acknowledges the frame and keeps the stream, as it does for a notice
  it did not declare. The frame is a business frame: Builder to Cortex, cursor
  above zero, acknowledged like the others and answered with nothing.
- Builder. Each notice is its whole list and replaces the last one; an empty
  list clears it. The list is of Sessions bound to the Builder and not closed,
  first those with an order in flight, then the most recently bound. It goes,
  the same, to every Cortex that declared the capability: the list names no
  model, user or order and says nothing of where an order will go. The Builder
  sends it when the stream is bound, when the list changed, and again from time
  to time so that it does not lapse. It never holds back an offer for a notice,
  stores none and resends none after a reconnect; after a restart it starts
  from an empty list.
- Cortex. It keeps the Sessions of notices apart from those it has orders of,
  bounded per Builder and in total, drops a Builder's list that was not renewed,
  and reads them ahead without delaying the reads it already makes. An id of a
  Session that does not exist, is closed or is bound to another Builder is
  ignored. How fresh a state read ahead must be when an order arrives is the
  rule of every such read.
- Vectors: `testdata/v1/task/dispatch_session_notice_v1.json`.

Upgrade order: (1) wire, (2) every Cortex, which may set
`dispatch.inline_input_max_bytes` at once, since a Builder that does not know
the header ignores it, (3) the Builder, which sets
`dispatch.inline_input_max_bytes` last. Each step is safe on its own in either
order of the last two: a Builder with the setting on sends nothing inline to a
Cortex that did not declare it. To turn the feature off, set either side to 0;
a Builder stops at its next offer, a Cortex at its next reconnect.

### OpenTaskStream

`IngressAPI.OpenTaskStream` opens a `TEXT_GENERATION` or `CHAT` order and
returns its output on the same call, which `OpenTask` and the `SubscribeOutput`
that follows it do in two. `OpenTask`, `SubscribeOutput` and `ResumeOutput` are
unchanged, and every other order keeps `OpenTask`. It is off unless a Builder
sets it.

- Request. `OpenTaskStreamRequest` is one message: `header`, exactly the
  `OpenTaskHeader` of `OpenTask` under every check of `OpenTask`, and `input`,
  the order's whole input, 1 to 524288 bytes, `header.input_size_bytes` long
  and hashing to `header.input_hash`. It is not chunked.
- Authentication. `header.request_envelope` has method `OpenTaskStream` and
  endpoint `/nexus.v1.IngressAPI/OpenTaskStream`
  (`dispatch.MethodOpenTaskStream`, `EndpointOpenTaskStream`). Its
  `body_digest` is the body of `OpenTask`: the same eight fields under
  `TRUEOPEN_SDK_BODY_OPEN_TASK_V1` (`dispatch.OpenTaskBodyDigest`); no digest
  domain is new. The method and the endpoint are typed fields of the signature,
  so a request signed for one of the two calls does not authorize the other.
  The expiry is a chain height, as for `OpenTask`; a session key may sign it as
  it may sign `OpenTask`; the replay records of the two calls are one set. One
  signature authorizes the order and the delivery of its output on the call.
- Negotiation. A Builder that serves the call declares it in the response
  header `Trueopen-Open-Task-Stream-Max-Input-Bytes`
  (`dispatch.OpenTaskStreamCapabilityHeader`, `ParseOpenTaskStreamCapability`):
  the most input bytes it takes, decimal, 1 to 524288; an absent, malformed,
  zero or larger value declares nothing. The recommended setting is
  `dispatch.RecommendedOpenTaskStreamMaxInputBytes` (262144). A Builder that
  does not serve it answers `Unimplemented` before it reads the order or
  reserves its sequence, and input above its bound `ResourceExhausted`; the
  client then sends the same order, with the same sequence, to `OpenTask`,
  signed again for that method. An order that is not `TEXT_GENERATION` or
  `CHAT`, or a request of another shape, is `NEXUS_INGRESS_MALFORMED`.
- Answer. The first `OpenTaskStreamResponse` is `opened`, once: the
  `OpenTaskResponse` of `OpenTask`. The Builder sends it as soon as the order
  is dispatched, without waiting for a Worker's accept. Every later message is
  `output`: what `SubscribeOutput` returns for the task, in the same order and
  under the same rules. Before `opened` the errors are those of `OpenTask`,
  after it those of `SubscribeOutput`, and never `Unimplemented`. When
  `opened.status` is `TAKEOVER_PENDING`, `opened` is the only message and the
  call ends normally; the client follows the takeover as after `OpenTask`. The
  call does not end by itself when no Worker accepts the order: a client reads
  `GetTaskEvents` beside it, as it does beside `SubscribeOutput`, and closes
  the call when the events say the order failed.
- One order. A Session and a sequence make one order, whichever of the two
  calls carries it and however often. From the moment the Builder starts to
  store the input, the order does not end because the client went away, and a
  client that is gone is not a user who stopped the order. A client that received no
  `opened` and no refusal does not know whether the order was opened: it sends
  the same order again under a fresh request nonce, and gets `opened` for the
  order it opened and its output from the start. It does not change the
  sequence or the Session for that, and changes the Builder only by the
  takeover of the Session. A request resent byte for byte
  is a replay. A client that received `opened` continues with `ResumeOutput`.
- Vectors: `testdata/v1/task/open_task_stream_v1.json`.

### Output vouchers

The user of a text order can sign how many output tokens of it it accepts so
far. No chain message carries a voucher.

Voucher. `OutputVoucherV1` names the order (`chain_id`, `session_id`,
`order_sequence`, `task_hash`), the attempt (`dispatch_ticket_hash`) and
`cumulative_tokens`, the count from the first output token on, counted as
`generated_token_count` is. It carries no amount: the price is in the order. Of
several vouchers of one order and ticket the one with the largest count stands for
all of them. `final` tells that the user signs no further voucher for the order; it
changes no amount. A voucher of another ticket says nothing about this one.

Digest and signature. `voucher_digest` is
`H_FIELDS_V1("TRUEOPEN_OUTPUT_VOUCHER_V1", schema_version, chain_id, session_id,
order_sequence, task_hash, dispatch_ticket_hash, cumulative_tokens, final)`: the two
counts as `u64_be`, the three hashes as raw 32 bytes and `final` as one byte, `00` or
`01` (`dispatch.OutputVoucher.Digest`). The signature fields are not in it. The user
signs EIP-712 typed data with the key that signed the order, its own or the session
key:

| | |
|---|---|
| domain | name `TrueOpen Output Voucher`, version `1`, chainId = `signature_chain_id`; no verifyingContract, no salt |
| type | `OutputVoucher(string chainId,bytes32 sessionId,uint64 orderSequence,bytes32 taskHash,bytes32 dispatchTicketHash,uint64 cumulativeTokens,bool isFinal,bytes32 voucherDigest)` |

`chainId` of the message is the `chain_id` field, `isFinal` is `final` and
`voucherDigest` is the digest above. `signature_scheme` is `eip712`.
`signature_chain_id` is the voucher's own, in 1..MaxInt64, and need not be the value
the order was signed with. The signature is 65 bytes `R || S || V` with `V` 27 or 28
and low `S`. A verifier recomputes the digest from the fields, recovers the address
and compares it with the signer of the order.

Vectors: `testdata/v1/task/output_voucher_v1.json` and
`output_voucher_eip712_v1.json`.

### Output stop

A user stops a `TEXT_GENERATION` or `CHAT` order with a final output voucher:
an `OutputVoucherV1` with `final` set, as "Output vouchers" above defines it. The
message, its digest and its signature are unchanged, and nothing of this
section reaches the chain. It is off unless the client, the Builder and the
Cortex all set it; without it an order runs to its end and is charged for all
its output.

- Messages. `IngressAPI.SubmitOutputStop` hands the voucher to the Builder that
  dispatched the order; it carries no request envelope, the voucher being
  signed. `DispatchStreamFrameV1.output_stop` (26) carries it to the Worker.
  `SubmitInferReceiptRequest.output_stop` returns it with the receipt, so that
  any Builder that takes the receipt can check it by itself. An output stop is
  at most 1024 bytes encoded (`dispatch.MaxOutputStopBytes`).
- Negotiation. A Cortex declares the frame in the HTTP request header
  `Trueopen-Output-Stop: 1` of the `DispatchStream` call, a Builder declares
  the call in the same header of its Ingress responses
  (`dispatch.OutputStopCapabilityHeader`); any other value declares nothing. A
  Builder sends the frame only on a stream whose request carried the header.
  It does not keep the frame in the retention it replays after a reconnect: on
  every stream that declares the header it sends again the vouchers it stored
  for the Cortex's orders that have not ended, and the Cortex drops one it
  already has.
- Valid. A Builder and a Worker apply the same checks. The form
  (`dispatch.ParseOutputStop`): `schema_version` 1, `signature_scheme`
  `eip712`, `final` set, `signature_chain_id` in 1..MaxInt64. Then: `chain_id` is the chain's; `session_id`,
  `order_sequence` and `task_hash` are the order's; `dispatch_ticket_hash` is
  the order's current ticket when the voucher arrives, and the receipt's
  `dispatch_ticket_hash` when it comes with a receipt; and the signature
  recovers to the signer of the order, the key that signed it even when the
  Session's key was changed since. `cumulative_tokens` may be any count, zero
  too: this section charges nothing by it.
- Builder. It runs `dispatch.ParseOutputStop` over the whole encoding it
  received before anything else, and answers `NEXUS_INGRESS_MALFORMED` when
  that fails; the frame it sends carries the eleven fields it parsed, encoded
  anew, and nothing else of what it received. It stores a valid voucher before it sends it on, keeps the first
  valid one of a ticket and answers a later one with the digest of the one it
  holds, and keeps it until the order is settled. `stored` says it holds the
  voucher, `forwarded` that the voucher is queued for the Worker, not that the
  Worker stopped. A voucher without `final`, or of another form, is
  `NEXUS_INGRESS_MALFORMED`; a signature that is not the order signer's is
  `SDK_AUTH_INVALID_SIGNATURE`; a ticket that is not the current one is
  `NEXUS_INGRESS_ATTEMPT_STALE`; an order the Builder does not know is
  `NotFound`; an order that has ended is answered with `forwarded` false. A
  Builder that does not serve the call answers `Unimplemented`.
- Worker. It stores a valid voucher, stops the generation and ends the output
  where it stands, with at least one token out: the output frames, the receipt
  and the audit material cover what it sent, with finish reason `USER_STOP`
  (`task.v1.FinishReasonV1`). A voucher that arrives after the output ended
  changes nothing. It writes that finish reason only on a valid voucher. A frame whose voucher is not valid is
  dropped and acknowledged, and the stream goes on.
- Receipt. A Builder checks the voucher it holds or the one handed in with
  the receipt. It never refuses a receipt, and never penalizes a Worker,
  because a voucher is missing or not valid; it may have the order audited.
- Vectors: `testdata/v1/task/output_stop_v1.json`.

### Input attestation

`DispatchParamsV1.input_attestation_schedule` lets a Worker state on its accept
that it holds the complete order input. The list is empty by default: then no
field below is used and every message and digest is what it was.

Row of an order. Each `InputAttestationRowV1` starts at `effective_height`. The
row of an order is the last one at or below `max(earliest_submit_height,
bound_change_height)` (`dispatch.InputAttestationRuleHeight`,
`InputAttestationRowAt`). Both heights are signed, so the chain, the Task Builder
and the Worker derive the same row at any time. All of them read the current list,
never the one a Session froze. An order before the first row is under mode 0.

| `mode` | Tickets | Accepts |
|---|---|---|
| 0 | carry no `issue_height` or `answer_by_ms` | carry no `input_held` |
| 1 | may carry both | may carry `input_held` |
| 2 | the winner ticket carries both | must carry `input_held` to be recorded |

Changing the list. Rows are in strictly increasing order of `effective_height`.
Outside genesis a row is only appended, and it starts at least the notice ahead of
the current height: one epoch plus `record_deadline_blocks`. A row that was
published is never changed or removed, so an earlier mode is restored by appending
a row. A mode rises by one at a time and may return to 0 at any row. There are at
most 64 rows; the last four may only have mode 0.

Negotiation. The new fields are strictly decoded, so they are used only on a stream
where both sides declared the HTTP header `Trueopen-Input-Attestation: 1`
(`dispatch.InputAttestationCapabilityHeader`): the Cortex on its `DispatchStream`
request, the Builder on the response, and only when the request carried it. A
winner ticket and accept also reach the other selected Task Builders and the
chain. The chain is therefore upgraded first, then every Task Builder, then the
Workers, and a row above mode 0 is appended last.

Ticket. `issue_height` is the committed height the Builder read when it issued the
ticket; `answer_by_ms` is the time by which it asks for an answer, before
`accept_deadline_ms`. They are set together: a ticket with one of them is
malformed, because the two frames have the same width and either alone would have
the projection of the other. A Worker answers only a ticket whose `issue_height` is
near the height it reads itself (50 blocks is recommended); `issue_height` may not
exceed the height that records the order.

Accept. A Worker sets `input_held` only for a ticket that carries `issue_height`,
and only after every part of the input the Builder provides has arrived and its
size and SHA-256 match the ticket and the order. `input_held` states receipt, not
storage: keeping the input is the Worker's own responsibility, and an input lost
afterwards does not change what the accept states. The Worker stores the signed
accept durably before it sends it, signs a ticket once, and sends the stored bytes
again after a reconnect or restart. The input may be stored before or after the
send, but is stored before the Worker signs an infer receipt for the order. A
Worker that lost it asks the Builder for it again. The Worker keeps the input until
the task is final, or until the record deadline when the order is never recorded.
`input_held` needs no `accept_height` and does not change its rules.

Input not there yet. Under mode 1 with `max_unwitnessed_skips` 0 the Worker may
accept without `input_held`, as before. Otherwise, before `answer_by_ms`, it sends
`DispatchInputPendingV1` once to each Builder that sent it the ticket and declared
the header. That message is no answer, has no signature and is never recorded; it
takes a business cursor and is not sent again on another binding. When the input
arrives the Worker sends its one accept or reject. If it is still missing shortly
before `accept_deadline_ms`, the Worker rejects with `INPUT_NOT_RECEIVED`. For an
order under mode 1 or 2, bytes whose size or hash differ from the ticket are input
that has not arrived, not an invalid ticket.

Record. The chain stores `input_attested`, `ticket_issue_height` and
`attestation_rule_height` in `TaskAssignmentState`. Under mode 0 all three stay
unset; otherwise `attestation_rule_height` is always written.

The new fields follow the others in the signing projection and only when set; an
encoded zero or false is rejected.

## Event routing and gap recovery

`EventTarget` is routing metadata, not permission to sign or read evidence. The
following targets are mandatory even when an event has no `session_id`. They
are derived in the event's committed state, deduplicated and ordered by role
number then raw20 address. Existing Task-party targets may be added as well.

| Codes | Required target |
| --- | --- |
| Task 132, 133, 134 (compensation claimed/paid/rebutted) | `BUILDER` at the claim's `builder_address`, `WORKER` at its `worker_operator_address` |
| Task 135, 136 (challenge opened/resolved) | `BUILDER` from `DispatchChallengeState.builder_address`, `OPERATOR` from its `challenger_address`; resolve the primary rather than infer the Builder from the challenger or task owner |
| Task 137 (dispatch fault) | `BUILDER` at the fault's Builder, plus `WORKER` when a compensated Worker is present |
| Hub 143, 144 (compensation funding / Builder VRF registration) | `BUILDER` at the named Builder |
| Hub 145 (service-key rotation registered) | `OPERATOR` at the affected operator, plus `BUILDER` targets for every member of the current BuilderSet; a rotating Builder also targets itself as `BUILDER` even when outside that set |

In particular, a pending Cortex announcement must reach the dispatching Builders;
labelling the Cortex operator's address as a `BUILDER` is not equivalent. Task
codes route through the Task role stream; Hub codes route through the protocol
stream. Clients use both streams. A global protocol subscription is also possible
but does not replace the mandatory targets. Events are hints: preflight and chain
admission enforce the current identity; pending offer admission is local only.

`DispatchChallengesByBuilder` and `DispatchCompensationClaimsByBuilder` recover
open items after a gap of any length. Both reuse shared height-pinned keyset
pagination and caps. Walk the two Builder-prefixed open indexes, never all
historical rows. Maintain indexes atomically with primary creation/terminal
transition/deletion; rebuild them from primary statuses on Genesis import and
check both directions. A terminal transition removes its open index immediately.
An overdue primary remains in the response until its handler actually closes it.

To recover, read every page at height H and resume event observation from H,
deduplicating by the business primary key. Restart from a fresh height if pinned
state is unavailable. Replay depth is a node deployment setting, never the sole
way to discover a legal claim/challenge or a prerequisite for mounting a defense.

## Dispatch source and transport rules

`E = earliest_submit_height / epoch_length_blocks`, without a genesis offset;
`reference_height = E * epoch_length_blocks`. `epoch_seed` is the raw R_h of that
height's committed verified beacon. Missing/unverified/placeholder sources fail
closed; no current-block, first-available-block, ZERO32 or genesis-hash substitute
exists. Epoch zero has no height-zero beacon, so dispatch starts only after the
epoch-one start beacon commits. Session funding and registration may bootstrap
before that. `ResolveEpochSeed` checks the common source/height projection;
consumers supply verified status from chain authority and use the existing
`DispatchVrfInputV1` signing projection. The fixture links source height/R_h,
epoch seed and the exact alpha used by its real ECVRF proof.

For a selected model/profile, `weight_inputs.profiles[]` is the authoritative
profile-specific source. Top-level `profile_support_fresh` and
`min_stake_snapshot` are projections of the matching entry; `candidate_weight`
uses that entry and the frozen member-level bond/performance/jail/exit inputs.
The member-wide `inference_capable` is only a summary and cannot grant capability
for a different profile. An absent matching profile is not eligible. Query,
pool construction and challenge recomputation must share this decision and
never fall back to live state. An in-pool member missing weight inputs is an
invalid snapshot. The current `VrfKey` Query intentionally has no by-epoch/history
RPC; auditors retain registration/cutover history or use archival state, and
cannot substitute a current key for an old ticket's key.

Stream bindings use schema version 1 and a fresh random 32-byte Cortex nonce.
Each direction has its own contiguous business cursors 1, 2, ... . Binding, ack
and keepalive frames carry cursor 0 and consume no business cursor. Ack 0 means
nothing acknowledged; an ack cannot cross a gap or exceed what was sent. Every
frame echoes the authenticated nonce; reconnect starts a new binding and nonce,
with business cursor 1. Do not re-sign or alter retained business messages,
including after service key cutover.
Before processing business frames, authenticate the binding with
VerifyDispatchStreamBinding. Cursor overflow
requires reconnect, never wraparound.

A local keepalive has at most one outstanding probe, with values increasing per
direction. A received value equal to that outstanding probe is its echo: consume
it without replying. Otherwise echo the peer probe once; discard repeated peer
probe values. This rule also applies when both peers probe at once. Probe timing
and liveness thresholds remain deployment settings. The strict decoder enforces
nonce width, binding version, control/business cursor separation and binding-frame
nonce consistency; cross-frame authentication, ack bounds and liveness require
the consumer's stream state.

For `MsgRecordDispatch`, `BatchItemResultV1.object_id` is the dispatch entry digest
or takeover entry digest for that input, including NOOP. It is not the record or
ticket hash. `item_index` identifies input position. `batch_kind` is
`DISPATCH_RECORD`; the result digest uses input order and each `(object_id,status)`
pair. The published batch fixture derives these IDs from the real signed record
and accept plus a takeover entry; it does not claim funded admission by Node.

## Consumer validation

ChatCompletionOutputUsage.cached_prompt_tokens reports the input tokens served
from the prefix cache for one request. It uses int32, like the existing usage
counts, and must be between zero and prompt_tokens inclusive. Prompt and total
counts already include these tokens. Adapters map it to the OpenAI-compatible
usage.prompt_tokens_details.cached_tokens field; cache writes are excluded.
Zero means no cache reads were reported. This is consumer telemetry, never an
input to signatures, receipts, commitments or on-chain accounting. Cortex and
gateway adapters must populate/forward it from engine usage in streaming and
non-streaming responses. The cortex.v1 package remains withheld as declared in
release/packages.json; adding this field does not freeze that whole package.

Wire checks establish schema and byte conformance, not a running blockchain.
Before genesis, Node must implement atomic per-entry admission, deterministic
bounded EndBlock queues, bank/escrow conservation, current-key authorization,
replay, all Genesis/export invariants, profile weight reconstruction and cleanup
guards. Nexus/Cortex/SDK must agree on the same released bytes and exercise a
complete funded localnet workflow, including takeover, rejection, compensation,
challenge and output reconnect. Fixture parameter values are conformance
examples, not approved network defaults.

Retired field numbers/names remain reserved. No old transport fallback, legacy
session decoder or account-funded order path should be reintroduced.

## Wallet funding signatures

CreateSession signs initial_deposit and initial_builder as well as an optional
key grant. DepositSession and FundBuilderCompensation use their declared Amino
names and field shapes. WithdrawSession uses a flat selected oneof: `amount`
is the WithdrawAmountV1 object containing its Amount, or `close` is boolean
`true`. The unselected action is absent. Missing/both actions, null/false/empty
object CLOSE are rejected. Native protobuf keeps CloseSessionV1. The complete
Amino documents, Web3 typed graphs, digests and signatures are published in
`testdata/v1/task/session_funding_amino_v1.json`. Consumers share the oneof
projection machinery with registered-key SET/CLEAR instead of cloning it.
