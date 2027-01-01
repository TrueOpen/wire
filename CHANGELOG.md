# Changelog

## Unreleased

### Stopping a text order on the user's final voucher (`nexus.v1`)

- `IngressAPI.SubmitOutputStop` (`SubmitOutputStopRequest`, `SubmitOutputStopResponse`),
  `DispatchStreamFrameV1.output_stop` (26) and `SubmitInferReceiptRequest.output_stop`
  (2), all carrying a `task.v1.OutputVoucherV1` with `final` set. The voucher, its digest
  and its signature are unchanged, and no chain message is.
- Declared in the header `Trueopen-Output-Stop: 1`; without it nothing changes.
  `dispatch`: `OutputStopCapabilityHeader`, `OutputStopCapabilityValue`,
  `MaxOutputStopBytes`, `OutputVoucherSchemeEIP712`, `ParseOutputStop`, and the strict
  decode of `task.v1.OutputVoucherV1`.
- PHASE1_CONTRACT "Output stop"; vectors `task/output_stop_v1.json`.

### Output vouchers of text orders (`task.v1`)

- `OutputVoucherV1`, under the new domain `TRUEOPEN_OUTPUT_VOUCHER_V1`: the user's
  signed, cumulative count of the output tokens of an order it accepts so far. It is
  signed with the key that signed the order, as EIP-712 typed data of the domain
  `TrueOpen Output Voucher`. Vectors `testdata/v1/task/output_voucher_v1.json` and,
  with signatures and negative cases, `output_voucher_eip712_v1.json`. Constants and
  the digest in `dispatch/output_voucher.go`. No chain message carries it.

### A call that opens a text order and returns its output (`nexus.v1`)

- `IngressAPI.OpenTaskStream`, with `OpenTaskStreamRequest` (the `OpenTaskHeader` and
  the whole input in one message) and `OpenTaskStreamResponse` (`opened`, then
  `output`). `OpenTask`, `SubscribeOutput` and `ResumeOutput` are unchanged.
- No digest domain is new: the request is an `SDKRequestEnvelopeV2` with method
  `OpenTaskStream` over the body of `OpenTask` (`TRUEOPEN_SDK_BODY_OPEN_TASK_V1`). The
  registry row of the domain says so.
- A Builder declares the call in the response header
  `Trueopen-Open-Task-Stream-Max-Input-Bytes`; without it nothing changes. `dispatch`:
  `MethodOpenTaskStream`, `EndpointOpenTaskStream`, `DomainSDKBodyOpenTaskV1`,
  `OpenTaskStreamCapabilityHeader`, `RecommendedOpenTaskStreamMaxInputBytes`,
  `ParseOpenTaskStreamCapability`, `FormatOpenTaskStreamCapability`,
  `OpenTaskBodyDigest`.
- PHASE1_CONTRACT "OpenTaskStream"; vectors `task/open_task_stream_v1.json`: a request
  signed by the wallet and one signed by a session key.

### Input of a media order with the offer, and a notice of Sessions (`nexus.v1`)

- `DispatchOfferV1.inline_input` may carry the input of an `IMAGE_GENERATION`,
  `VIDEO_GENERATION` or `SPEECH_GENERATION` order, on a stream whose Cortex declared it
  in the request header `Trueopen-Dispatch-Inline-Media-Input-Max-Bytes`. No field is
  new and no signed message changes; the text header keeps declaring text orders only.
  `dispatch`: `InlineMediaInputCapabilityHeader`, `RecommendedInlineMediaInputMaxBytes`
  (65536), `InlineMediaInputTaskType`, `InlineOfferInputBound`,
  `ParseInlineMediaInputCapability`, `FormatInlineMediaInputCapability`.
- `DispatchStreamFrameV1.session_notice` (25, `DispatchSessionNoticeV1`): the Sessions a
  Builder may soon send orders of, at most 32 ids in ascending order, unsigned. Sent
  only on a stream whose request carried `Trueopen-Session-Notice: 1`. `dispatch`:
  `SessionNoticeCapabilityHeader`, `SessionNoticeCapabilityValue`,
  `MaxSessionNoticeEntries`, `ValidateSessionNoticeIDs`. Strict decode knows the
  message and does not check the list: a Cortex drops a notice whose list is not valid
  and keeps the stream.
- Both are off unless a Cortex and a Builder set them; a stream that declares neither
  carries the bytes it carried before. PHASE1_CONTRACT "Inline offer input" and "Session
  notice"; vectors `task/dispatch_offer_media_input_v1.json` and
  `task/dispatch_session_notice_v1.json`.

### A panel without a result (`task.v1`)

- `EventV1PanelUnresolved`, with `V1PanelUnresolvedReasonV1`: a task ended because no
  seats were free for it or its panel had no two matching votes. Its conclusion is
  `UNVERIFIED_TIMEOUT` (the Worker is paid) or `MATERIAL_UNAVAILABLE` (the user is
  refunded in full, the Worker is paid nothing); read it from `EventV1PanelConcluded`.
  `valid_votes` is at most 4. New event only; no message, state or parameter changes.

### Penalties that wait to be carried out (`task.v1`)

- `Query.PendingPenalty` and `Query.PendingPenalties`, with `PendingPenaltyKindV1` and
  `PendingPenaltyV1`: what a pending penalty of a GPU node or a Verifier is for, by its
  id, and the list of them. The members of the account that reviews penalties decide by
  id. New messages in `query_pending_penalty.proto`; no state, message or parameter
  changes.

### Verification fees the user does not pay, or gets back (`task.v1`)

- `SettlementPlanV1.waived_verify_share` (44) and
  `TaskSettlementState.waived_verify_share` (57): the verify share of a task whose
  audit ended `UNVERIFIED_TIMEOUT`, left with the user as part of the refund. The plan
  frames it only when it is not zero, so no existing settlement_plan_hash changes.
  The preimages of `TRUEOPEN_SETTLEMENT_PLAN_V2` and `TRUEOPEN_SETTLEMENT_PLAN_V3`
  are extended in place; `TRUEOPEN_SETTLEMENT_PLAN_V1` refuses the field.
  Vectors `settlement_plan_v2_waived`, `settlement_plan_v3_waived` and, with the hash
  of the plan without the field, `settlement_plan_v2_waived_zero` and
  `settlement_plan_v3_waived_zero`, and
  `settlement_plan_v3_waived_gateway_fee_to_security_fund` for fields 43 and 44
  together.
- `RecheckOrderState` 12-14 and `EventRecheckOrderEnded` 7-8: the verification fee the
  user of a rechecked order gets back, and whether it was paid or recorded as arrears.
- `VerifierArrearsState.kind` (12) and `refund_target` (13): a row can be owed to a
  user. The rows of both kinds share one queue; every row written before the fields
  existed is owed to a Verifier. `EventVerifierArrearsRecorded.kind` (6).
- `EventVerificationFeeRefunded`, once per order when the coins move.

### A winner whose dispatch is paused (`task.v1`)

- `DISPATCH_WINNER_INELIGIBLE_REASON_V1_PAUSED` (6): the record is refused because the
  chain has stopped new orders for the winner, for example because its audit material was
  late. The receipt leaves the ticket out of dispatch compensation. It is not a fault and
  not a performance count.

### Pauses, frozen pay and reviews of a Worker (`task.v1`, `hub.v1`)

- `VerificationParamsV1.fault_pause_rules` (252): a pause that grows with every
  repetition, one rule per kind: orders without a result, missed verifications,
  unrevealed results (two kinds) and refused probes. It takes no money. State:
  `FaultPauseState`, `GenesisState.fault_pauses` (131).
- `VerificationParamsV1.freeze_rule` (253) with 254-264: while a fault of a Worker is
  looked into, all of its unpaid orders are held, for a limited time. What is left
  undecided goes to a review by people; what they do not decide in time is paid, or
  refunded when nobody but the Worker says how much is billed. An executed penalty
  forfeits the unpaid orders. State in `v1_freeze.proto`, `GenesisState.freeze` (132),
  and new fields of the batch, audit, escalation, sporadic hit, pending effect and
  recheck rows.
- Both groups are framed in the params hash only when set, so no earlier body changes
  its commitment; the vectors are `verification_groups_fault_pause`,
  `verification_groups_freeze` and `verification_groups_all_with_freeze`.
- `MsgResolveSettlementReview`, `MsgResolveConvictionReview`, `MsgDismissFreezeCause`
  and `MsgSetWorkerServicePause`; the queries `WorkerFreeze`, `OperatorPauses`,
  `SettlementReview`, `SettlementReviews`, `SettlementReviewOrders`, `OrderPay` and
  `EvidenceUse`.
- `DISPATCH_REJECT_CODE_V1_WORKER_FREEZE_LIMIT` (49), with
  `DISPATCH_WINNER_INELIGIBLE_REASON_V1_FREEZE_LIMIT` (7), refuses a record above
  `freeze_inflight_cap`.
- `MaterialPauseState` keeps what a stop replaced (5-8), so that it can be undone.
- `custody.v1`: `MsgCustodyResolveSettlementReview`, `MsgCustodyResolveConvictionReview`
  and `MsgCustodyDismissFreezeCause` (action kinds 20-22) let the custody accounts that
  are the review authorities of `task.v1` decide. They have no delay. The domain
  `TRUEOPEN_CUSTODY_ACTION_V1` has a variant and a vector of each.
- `ServiceBondState.pause_reasons` documents the bit 8 and gets 16, 32 and 64.

### Mint and burn of the business denom (`issuance.v1`, `custody.v1`)

- New package `issuance.v1`: `MsgBurn` for any holder, and the state of a module that
  mints and burns the business denom: limits, totals, a pause, one `MintRecord` per
  deposit and one `BurnRecord` per burn. Queries by deposit reference, burn sequence,
  withdrawal reference, burner and UTC day. There is no message to mint: the members of
  a custody account do it.
- `CustodyActionKind` 16-19: `MINT`, `REMINT`, `RESUME_ISSUANCE` and
  `SET_ISSUANCE_PARAMS`, with a proposal message each, and the variants of
  `TRUEOPEN_CUSTODY_ACTION_V1` for them. `MsgCustodyPauseIssuance` is no proposal: one
  member stops the mints.
- `release/packages.json` withholds the package until a test network has run it.

### Service without a bond, and the admission check (`hub.v1`, `task.v1`)

- `HubParamsV2.no_bond` (21), `NoBondParamsV1`: a credit that admits GPU nodes without
  a bond of their own, and a check of every Worker and model with one order before
  dispatch. Framed in the params hash only when set, so no earlier body changes its
  commitment; the vector is `hub_params_v2_no_bond`.
- `AdmissionCheckState` with `GenesisState.admission_checks` (131),
  `MsgRequestAdmissionCheck`, the queries `AdmissionCheck` and `AdmissionChecks` (the
  checks of one status), and `EventAdmissionCheckChanged` (code 151).
- `DispatchRecordState.admission_check` (25) marks the record of a check order. False
  in rows written before the field existed.

### How a replaced service key ended (`hub.v1`)

- `BuilderState.previous_key_revoked` (16), `CortexNodeState.previous_key_revoked`
  (17) and `CurrentServiceKeyViewV1.previous_key_revoked` (14) record whether the
  previous generation was revoked or retired by an ordinary rotation. False in rows
  written before the field existed.

### Reject code of a late dispatch record (`task.v1`)

- The contract text of `DispatchParamsV1.unbonding_claim_exclusion_height` (33) says
  which code a record past its deadline gets when it is refused for another reason,
  too. No field, encoding or rule changes.

### Refused receipts of a Worker are recorded (`task.v1`)

- `VerificationParamsV1.max_refused_receipt_records_per_period` (251): how many valid
  receipts of one Worker and settlement period, not taken from the Worker itself, are
  recorded, so that the inference deadline is not counted as missed. Zero, the value
  of every existing body, records none and leaves the params hash unchanged.
- `WorkerRefusedReceiptCountState`, `GenesisState.worker_refused_receipt_counts` (128)
  and `refused_receipt_task_ids` (129), the query `WorkerRefusedReceipts`, and the
  events `EventWorkerReceiptRefused` and `EventWorkerRefusedReceiptExpired`.
- Two vectors in `testdata/v1/task/params_groups_v1.json` set the field.

### Every params field is in a vector

- `verify-params-fixture` takes both parameter fixtures at once and fails for a field
  of a params message that is in no vector.
- `task/params_groups_v1.json`: `verification_groups_recheck`, fields 209-244 without
  232-237 and 246-249.
- The note of `TRUEOPEN_TASK_PARAMS_V1` lists every optional group of
  `VerificationParamsV1`, their order and the number that leads each. No encoding and
  no hash changes.
- `DispatchParamsV1.unbonding_claim_exclusion_height` (33): the contract text says that
  from this height on a record past its deadline is `RECORD_LATE` and leaves no
  winner-ineligible marker of any reason.

### Vectors of the optional verification parameters (`task.v1`)

- `testdata/v1/task/params_groups_v1.json`: bodies at schema version 3 without the
  optional groups of `VerificationParamsV1`, with fields 246-249 alone, with every
  group but 209-244, and with all of them.
- `verify-params-fixture` knows every such group, the uint32 that leads it and its
  place in the frame, and checks both fixtures. No schema and no existing vector
  changes.

### Faults of being late are recorded only (`task.v1`)

- `VerificationParamsV1` 246-249: `timeout_fault_rule` 1 records an accepted order
  without a result, a ticket both accepted and rejected, and a missed Verifier seat
  without taking or stopping anything. `material_pause_blocks`, `_window_blocks` and
  `_max_blocks` stop new orders for a short time after late or missing audit
  material. `MaterialPauseState` and `EventMaterialPaused` go with them.
- All four are zero by default, which keeps the earlier rules and every published
  params hash.

### Limits of the omission charges of one order (`task.v1`)

- `DispatchParamsV1.max_omission_penalties_per_order` (36) and
  `max_omission_compensations_per_order` (37): how many times the OMISSION penalty and
  the compensation of one Worker the upheld OMISSION challenges against one order can
  add up to. Zero, the value of every earlier body, keeps the earlier rule: no limit.
- The two fields are framed together in the params hash, only when at least one of them
  is set, so no existing params hash changes. New vector
  `task_params_v1_omission_limits`.
- `EventBuilderDispatchFaultRecorded.penalty_capped` (9) and `compensation_capped` (10)
  tell an amount that a limit lowered from one the Builder's account could not cover.

### Limits of the dispatch compensation (`task.v1`)

- `DispatchParamsV1.unbonding_claim_exclusion_height` (33): from this height on, a
  record refused because of its winner's own unbonding leaves a winner-ineligible
  marker, and its ticket carries no dispatch compensation.
- `DispatchParamsV1.worker_claim_window_blocks` (34) and
  `max_worker_claims_per_window` (35): how many compensation claims one Worker
  registers in a number of blocks. `DISPATCH_REJECT_CODE_V1_COMPENSATION_CLAIM_LIMIT`
  (48) refuses a claim above it, which may be sent again later.
- Zero keeps the earlier rules. The three fields are framed together in the params
  hash, only when at least one of them is set, so no existing params hash changes.
  `verify-params-fixture` checks that no two choices of the optional fields of a
  params message have the same frame shape.

### Unpaid orders are audited after an audit without material (`task.v1`)

- `VerificationParamsV1`: `must_audit_orders` (209), `must_audit_orders_max` (211),
  `recheck_unpaid_orders` (212), `must_audit_network_max_open` (213),
  `recheck_max_order_age_blocks` (240), `recheck_hold_max_blocks` (241),
  `recheck_count_reference_reports` (242) and `must_audit_decay_blocks` (243). All
  are 0 by default, which keeps the earlier rules.
- `v1_recheck.proto`: `RecheckTriggerState`, `RecheckHoldState`,
  `RecheckOrderState`, `WorkerMustAuditState`, their events and the queries
  `RecheckOrder` and `WorkerRecheck`; `GenesisState.recheck` (127).
- `AuditTriggerKindV1`: `MUST_AUDIT` (5) and `RECHECK` (6);
  `TaskAuditMetaState.recheck_open` (46).
- `WorkerBatchState`: `recheck_held_amount` (19), `recheck_held_count` (20),
  `recheck_refunded_amount` (21) and `recheck_selecting_count` (22).
- `VerificationParamsV1.recheck_unseated_reference_reports` (244),
  `RECHECK_REASON_V1_REFERENCE_REPORTS` (3) and `EventRecheckNotStarted`: an order
  whose panel has no seat can start a recheck from reference reports.

### Graded penalties and quota refunds (`task.v1`, `stakebook.v1`, `emission.v1`, `hub.v1`)

- `VerificationParamsV1` 232-237: further objective faults can go on the Worker's
  cheat ladder, unfinished accepted orders can pause a GPU node, and a penalty that
  nobody decides on holds a withdrawal for a limited time only. `PendingCheatEffectState`
  26-34, `CheatHistoryEntryV1.kind` (4), three `PendingCheatEffectKindV1` values and
  the `EXTEND` action go with them. `PenaltyHoldCount` counts the holds of an account
  that ran out undecided. A Verifier's pending penalty follows the same limits
  (`V1VerifierPendingPenaltyState` 11-17). `EventInferTimeoutPaused` lists the
  orders behind a pause, each with its gateway.
- `StakebookParamsV1` 28-36: a validator slash can be limited to its own stake, and a
  proven gateway fault can lead to a penalty, from a height per kind of fault. New
  `GatewayPenaltyState`, `GatewayPendingFault`, `MsgResumeGatewayDispatch`,
  `MsgResolveGatewayPenalty` and the `GatewayPendingFaults` query.
- `DISPATCH_REJECT_CODE_V1_GATEWAY_STOPPED` (47): the record of an order from after a
  penalty stopped the gateway. `dispatch.ChallengeID` takes challenge kind 6.
- `task/v1/penalty.proto`: `MsgChallengeDispatchInputMismatch` (challenge kind 6),
  `MsgClaimGatewayFaultPay`, and the state that takes the emission of an order back.
- `TaskFeeParamsV1.quota_retry_interval_blocks` (16),
  `EconomicsParamsV1.overcharge_refund_daily_cap` (7), `QuotaOverchargeState` and
  `MsgDecideQuotaRefunds`: a fee charged above a channel quota that could not be read
  is refunded from the treasury.
- `DispatchCompensationClaimState.accept_height` (19) keeps the height the Worker
  signed in its acceptance.
- `DayClawback` (`emission.v1`) bounds what is taken back from one address per day.
  `EmissionParamsV1.minted_day_clawback_from_day` (31) is the first day it applies to.
- `GatewayLapseReasonV1` 4 and 5: stake and penalty.
- Every new parameter is zero by default, which keeps the earlier rules and every
  published params hash.

### Emergency upgrade (`timelock.v1`, `custody.v1`)

- `timelock/v1/emergency.proto`: the foundation's account proposes the name and the
  digests of a binary, more than two thirds of the validators agree with
  `MsgSignEmergencyUpgrade`, and after a wait in which the timelock's canceller can
  refuse it, the plan is written. It needs no vote and carries no other message.
- `MsgCustodyProposeEmergency` (kind 13), `MsgCustodyWithdrawEmergency` (14) and
  `MsgCustodyVetoEmergency` (15). `MsgCustodyExpediteUpgrade` is retired.
- `TimelockParamsV1.emergency_lane_enabled` (7), `timelock.v1.GenesisState.emergency`
  (6), and the query `EmergencyUpgrade`.
- Hash domains `TRUEOPEN_EMERGENCY_UPGRADE_V1` and `TRUEOPEN_EMERGENCY_PROGRAM_V1`.

### Rules of the final economic model (`timelock.v1`, `custody.v1`, `stakebook.v1`, `task.v1`, `emission.v1`)

- `MsgAcceptTimelockCanceller`, `MsgCustodyAcceptCanceller` (kind 12): a new canceller
  of the timelock has to accept before it replaces the present one.
  `GenesisState.pending_canceller_address` (5) holds the one that has not.
- `MsgSetDelegationClosed`, `ValidatorStake.delegation_closed` (11): a validator can
  stop taking new delegations. `ValidatorView.accepts_delegation` (5) tells it.
- `verified_cards` in `MsgAllocateBootstrap` (6), `BootstrapSlot` (6) and the custody
  proposal (7 and 5), with `RoleCap.per_cluster_cap` (4): the bootstrap funds of a GPU
  node with several cards. It is part of the custody action hash.
- `UnreportedOrderState`: an order that could not be written to the day ledger is
  written later.
- `EmissionParamsV1.max_order_amount` (29): the most of one order that earns emission.

### A day whose settlement fails no longer holds back later days (`emission.v1`)

- `DAY_STATUS_SET_ASIDE` (4) and `DayRecord.set_aside` (35, `DaySetAside`): after
  repeated failures the most the day can pay is reserved, later days are settled as
  usual, and the day is paid once its settlement succeeds.
- `RewardClaimCursor.skipped_minted_days` (5): the days a delegator is still to be
  paid minted rewards for although later ones were claimed.
### Receipts a Worker submits itself wait for the Task Builder (`task.v1`)

- `VerificationParamsV1.receipt_pending_blocks` (238),
  `TaskAuditMetaState.receipt_confirmation` (44) and
  `AUDIT_CONCLUSION_V1_RECEIPT_UNCONFIRMED` (8): such a receipt waits for the
  recording Task Builder's check and is refunded without an audit when none comes.
- `delivery_check` in `BatchReceiptEntryV1` (7) and `SlowReceiptAttestationV1` (12):
  the Task Builder states whether it holds the output.
- `MsgSubmitInferReceipt.output_confirmation` (4) with `OutputStorageConfirmationV1`,
  and `TaskAuditMetaState.output_confirmed_by_gateway` (45): a Task Builder that
  confirmed the storage of the output cannot state that none reached it.
- `GenesisState.gateway_receipt_counts` (126) and the query `GatewayReceiptCounts`;
  `QueryTaskBillingAttestationResponse.receipt_confirmation` (7) and
  `check_due_height` (8).

### Stake voting starts after the stake stayed for a while (`stakebook.v1`)

- `StakebookParamsV1.stake_voting_activation_days` (27) and
  `GenesisState.stake_voting_since_time` (27): voting moves to real stake only after
  the total has been at `stake_voting_activation_total` for this many days without a
  break. While the total is lower again afterwards, a proposal also needs a yes from
  more than half of the validators.

### More than half of the validators must agree (`stakebook.v1`)

- `StakebookParamsV1.validator_votes_need_majority` (26) and
  `ProposalVoteState.validator_majority` (11): before stake voting is active, a
  proposal can also require a yes from more than half of the validators that can
  vote. False, the default, changes nothing.

### A software upgrade can leave the timelock early (`custody.v1`, `timelock.v1`)

- `MsgCustodyExpediteUpgrade`, `CUSTODY_ACTION_KIND_EXPEDITE_UPGRADE` (11) and
  `CustodyAction.expedite_upgrade` (11): the members of the custody account that
  is the timelock's `canceller_address` let one queued operation run at once. Only
  an operation that is one `MsgSoftwareUpgrade` qualifies.
- `QueuedOperation.expedited_by_address` (13), `expedite_reason` (14) and
  `expedited_height` (15), and `EventOperationExpedited`, record it.

### Daily limits on what earns emission (`emission.v1`)

- `EmissionParamsV1.reward_flow_bps_of_bond` (27): how much of a node's flow may
  earn emission on a day, as a part of its bond.
- `EmissionParamsV1.operator_daily_reward_bps_of_bond` (28), with
  `DayPayeeWeight.capped_weight` (10) and `DayModelFlow.capped_gpu_weight` (18): the
  largest daily reward of a GPU node operator, as a part of its bond.
- `EmissionParamsV1` fields 23-26 replace constants of the chain. Zero keeps the
  value of the constant.
- `GenesisState` fields 27-29 with `NodeWeightShare`, `DayModelPoolWeight` and
  `NodeDayBond`: what the limits of open days read.
- `GenesisState` fields 31-32 with `NodeRecordDayFlow` and `DayCheckFee`: the daily
  limits belong to the day an order was recorded for dispatch, and the check fees of
  flow above the limit of a node have no weight.

### Input attestation on an accept (`task.v1`, `nexus.v1`)

- `DispatchParamsV1.input_attestation_schedule` (32, `InputAttestationRowV1`): from
  which height orders are dispatched with an input attestation. Empty keeps the
  earlier rule. It is framed in the params hash only when it is not empty, so no
  existing params hash changes.
- `DispatchAcceptV1.input_held` (10) and `DispatchTicketV1.issue_height` (28) and
  `answer_by_ms` (29). They enter the signing projection only when set, so messages
  without them keep their digest; an encoded zero or false is rejected, and so is a
  ticket with only one of its two fields. An implementation that does not know the
  fields rejects a message that carries them: both sides of a stream opt in with
  the header `Trueopen-Input-Attestation`.
- `DispatchStreamFrameV1.input_pending` (24, `DispatchInputPendingV1`) and
  `DISPATCH_REJECT_REASON_V1_INPUT_NOT_RECEIVED` (6), for such streams only.
- `TaskAssignmentState.input_attested` (27), `ticket_issue_height` (28) and
  `attestation_rule_height` (29), unset for every order under mode 0.
### The bond that dispatch admission counts (`hub.v1`)

- `QueryServiceBondResponse.admission` (2, `ServiceBondAdmissionV1`): the bond in
  force with the usable bootstrap funds, what open orders leave of it, the bond
  floor of each tier for this operator, and the bootstrap funds in it with the time
  from which they no longer count. Query only; no state and no digest changes.

### Recording an accepted order by its Worker (`task.v1`, `nexus.v1`)

- `Msg/RecordOwnDispatch`: the winner records the order with the entry a Task
  Builder would submit. Used only in Sessions frozen with
  `worker_record_window_blocks`.
- `DispatchStreamFrameV1.dispatch_record` (23, `DispatchRecordNoticeV1`), opt-in
  per stream with the header `Trueopen-Dispatch-Record-Notice`.
- `TaskAuditMetaState.dispatch_recorded_by_worker` (43), `GatewayStandingState`,
  `GenesisState.gateway_standings` (122) and `Query/GatewayStanding`.

### Where the gateway share went (`task.v1`)

- `TaskAuditMetaState.gateway_share_rule` (42),
  `SettlementPlanV1.gateway_fee_to_security_fund` (43),
  `TaskSettlementState.gateway_fee_to_security_fund` (56) and
  `SETTLEMENT_ITEM_KIND_V1_SECURITY_FUND` (14). The plan frames its field only
  when it is true, so no existing settlement_plan_hash changes.
- `DayDispatchFlow.gateway_amount` (9, `emission.v1`): such an order earns the
  gateway no emission. Empty in a row written before the field existed, where it
  means `amount`; `"0"` is a real zero.

### Transaction fee rules enforced by every block (`hub.v1`)

- `TxPolicyParamsV1`: the least fee per gas, the size of a paying transaction, and
  the gas allowances under which gateways, GPU nodes and custody members send
  protocol messages without a fee. A message the chain waits for from its signer
  never needs one. The zero value keeps today's behavior, where the least fee is
  each node's own mempool setting.
- `MsgUpdateTxPolicy`, `Query/TxPolicy`, `Query/ProtocolQuota`, and
  `GenesisState` fields 126-127.

### Custody accounts review pending penalties (`custody.v1`)

- `MsgCustodyReviewPenalties`, `CUSTODY_ACTION_KIND_REVIEW_PENALTIES` (10) and
  `CustodyAction.review_penalties` (10): the members of a custody account cancel
  or hold pending penalties of `x/task`, so that no single key has that right. The
  approval that reaches the threshold does it, without a delay.

### Every dispatch round starts at rank 0 (`task.v1`)

- `DispatchRecordV1.walk_rule` (23): how the rounds of a record walk the drawn
  order. It enters the signing projection only when set, so a record without it
  keeps its digest; an encoded zero is rejected. An implementation that does not
  know the field rejects a record that carries it, so the chain is upgraded
  before the Task Builders.
- `DispatchParamsV1.full_walk_height` (31): orders with an
  `earliest_submit_height` at or above it are walked from rank 0 in every round.
  Zero keeps the earlier walk. It is framed in the params hash only when set, so
  no existing params hash changes.

### Receipts submitted by the Worker (`task.v1`)

- `VerificationParamsV1.receipt_worker_window_blocks` (230) and
  `unsubmitted_gateway_share_rule` (231). Zero keeps the earlier rule for each.
  They are framed in the params hash only when at least one is set, so no
  existing params hash changes.

### How long an accept is good for, and recording by the Worker (`task.v1`)

- `DispatchParamsV1.accept_expiry_blocks` (24) and `worker_record_window_blocks`
  (25): both zero keeps the earlier rule. They are framed in the params hash only
  when at least one is set, so no existing params hash changes.
- `DispatchAcceptV1.accept_height` (9): the committed height the Worker signed at.
  It enters the signing projection only when set, so an accept without it keeps its
  digest; an encoded zero is rejected. An implementation that does not know the
  field rejects an accept that carries it, so a Worker sets it only for a Builder
  that announced support.

### Copies of the locked audit material

- New `nexus.v1.AuditReplicaService.FetchAuditReplica`, signed under
  `TRUEOPEN_C4_REPLICA_REQUEST_V1`: the selected Task Builders of a sampled task
  may keep and serve their own copy of the locked material. Nothing on chain
  changes; `MaterialLockState.holder_builder` alone still rules on reports.
- `auditmaterial.SealKeyForBuilder` / `OpenSealedKey`: the audit key travels
  between Task Builders sealed to the recipient's registered service key.
- `docs/V1_AUDIT_MATERIAL.md`: a Verifier asks the holder first and may then ask
  the task's other selected Task Builders.

### Frozen bootstrap funds per role, days the chain ran and beneficiary changes (`stakebook.v1`, `emission.v1`, `task.v1`)

- `BootstrapRoleUsage.frozen` (3) and `StakebookParamsV1.frozen_releases_role_cap`
  (25): funds a slash froze keep taking a part of their role's cap unless
  governance sets the parameter.
- `DayRecord` fields 31-34 count the days the chain ran, so that a halt does not
  shorten the wait before a day's rewards are minted or the period to claim them.
- `RewardDebt`, `GenesisState.reward_debts` (26), `EventRewardDebtChanged`,
  `QueryRewardsResponse.outstanding_debt` (6) and
  `TaskSettlementState.emission_day` (55): an order revoked after its rewards were
  minted is taken off later rewards.
- `EventLedgerStepFailed`, and `rows_withheld` (6) in `MsgClaimRewardsResponse` and
  `EventRewardClaimed`.
- A change of a vesting beneficiary waits and lapses: `VestingGrant` fields 10-11,
  `EmissionParamsV1` fields 21-22 and `EventBeneficiaryProposed` fields 4-5.
- The paged queries of `stakebook.v1` say what they do: a limit above 200 means
  200, rows are in the order of the address bytes, and only an empty next value
  ends a list.

### Bond funders, and state the economic model could not export (`hub.v1`, `stakebook.v1`, `task.v1`)

- `MsgRegisterBondFunder` records an account that funds an operator's bond in
  `ServiceBondState.bond_funder_addresses`. The operator and the funder both sign.
  Reported by `EventBondFunderRegistered`.
- `stakebook.v1` `GenesisState.operator_floors` (26): the operator threshold each
  gateway and validator first met. Without it an export dropped that protection.
- `FeeRule5GenesisState.unbooked_validator_cash` (4).
- `Query/ChannelSlot` and `Query/PayerChannel` return their payers and proposals
  in pages: request fields 2-4 and 2-3, response fields 11-12 and 3.

### Time limit for a failing Hub end-block step (`hub.v1`)

- `HubParamsV2.max_end_block_step_failure_seconds` (19): how long one Hub
  end-block step may fail in every block before the chain stops. Zero keeps the
  older rule of 100 blocks in a row, whose length in time depends on the block
  interval. Allowed and framed from schema version 4 on, like `economics`: bodies
  below version 4 keep their commitment, and the unreleased vector
  `hub_params_v2_economics` changes.

### Fee rule 5: protocol fee on top, by channel quota (`task.v1`, `hub.v1`)

- `TaskFeeParamsV1` fields 10-15: gateway and validator parts of the protocol
  fee, renewal group limits, immediate settlement switch and exposure limit. A
  fee rule 2 body still frames fields 1-7 and a fee rule 3 body fields 1-9, so
  every published commitment keeps its value. Version 4 is not used.
- `TaskBudgetState` fields 25-32 freeze both protocol fee rates, the two parts,
  the channel, the quota day and the reserved quota at admission.
- `SettlementPlanV1` fields 29-42, `TaskSettlementState` fields 39-52 and
  `SettlementItemKindV1` 10-13. A fee rule 5 plan commits under the new domain
  `TRUEOPEN_SETTLEMENT_PLAN_V3`, over fields 1-19 and 29-42.
- An order counts as drawn, as the renewal of an anchor task, or as commercial.
  The chain derives this from the signed dispatch ticket;
  `MsgRecordDispatch.dispatch_bases` only names another anchor for a renewal and
  cannot make an order commercial. The signed order and dispatch record formats
  do not change.
- A renewal group is bound to the payer, session, model profile and worker of its
  anchor (`RenewalGroupState` 7-9) and its limit includes the anchor order.
- `TaskSettlementState` fields 53-54 keep the emission amount and the reason an
  order was excluded.
- The admission amounts of fee rule 5 are documented at `TaskOrderV3`, with `testdata/v1/task/fee_rule_5_economics_v1.json`.
- `task/v1/fee_rule_5.proto`: renewal groups, amounts paid at finality,
  `EventImmediatePaid`, `EventImmediateClawedBack` and `Query/TaskFeeBreakdown`.
- `HubParamsV2.economics` (18), framed from schema version 4: unbonding time in
  seconds, the refundable model registration deposit, the yearly treasury cap, the
  large spend line and the time role fault receipts are kept.
- Service unbonding by time: `UnbondingState.mature_time` (9), also in the
  response and the event. `RoleFaultState.recorded_time` (12).
- `ServiceBondState.bond_floor_snapshots` (25): a raised bond floor does not reach
  operators that joined earlier.
- `ModelState` fields 17-19, `MsgRefundModelRegistrationDeposit` and
  `MsgDelistModel`: a deposit can be refunded once the model was ACTIVE or DELISTED
  for `model_deposit_hold_seconds`.
- `SlashSummaryState.bootstrap_debit` (19).
- `MsgTreasurySpend` and `MsgReplaceBuilderSet`: governance messages that do not
  depend on the proposal and so can wait in a timelock. From schema version 4 on
  they replace `ExecuteTreasurySpendV1` and `ReplaceBuilderSetV1`.
- Vectors: `settlement_plan_v3`, `task_params_v1_fee_rule_5`,
  `hub_params_v2_economics`. Existing vectors are unchanged.

### Parameters for the submission of audit material

- `VerificationParamsV1` 193-198: `late_unsubmitted_rule`,
  `late_unsubmitted_slash_tier2_bps`, `late_unsubmitted_tombstone_count`,
  `late_unsubmitted_forfeit_batch`, `late_unsubmitted_jail_blocks`,
  `late_submission_slash_bps`. Rule 0 keeps the behaviour of v0.7.0; rule 1
  takes the values from the parameters. The fields enter the params hash only
  when one of them is set, so existing parameter commitments do not change.
- `PendingCheatEffectState.keep_batch` (24), `V1UnsubmittedEntryV1.uncounted` (4).

### Audit material committed by the Worker

- `VerificationParamsV1` 199, 200, 214, 215: `material_lock_rule`,
  `material_no_progress_blocks`, `escalation_extensions_max`,
  `material_fault_min_references`. Rule 0 keeps the behaviour of v0.7.0. The
  fields enter the params hash only when one of them is set.
- `WorkerMaterialCommitmentV1`, signed under `TRUEOPEN_V1_MATERIAL_COMMITMENT_V1`;
  `MaterialReceiptAttestationV1` 7-8 carry its nonce and signature.
  `nexus.v1.AuditMaterialService/SubmitMaterialCommitment` hands it to a Task
  Builder.
- `Msg/RegisterAuditMaterial`: the Worker registers its bundle itself.
- `cortex.v1.WorkerMaterialService/FetchWorkerMaterial`, its request signed under
  `TRUEOPEN_V1_WORKER_MATERIAL_REQUEST_V1`, and
  `SERVICE_ENDPOINT_KIND_WORKER_MATERIAL` (6).
- `MaterialLockState` 20-24, `V1MaterialSourcesOpenReasonV1`,
  `EventV1MaterialSourcesOpened`, `EventV1MaterialLocked` 6-7,
  `V1DataUnavailableReportState.no_progress_due_height` (14).
- `AUDIT_CONCLUSION_V1_MATERIAL_UNAVAILABLE` (7) with
  `TaskAuditMetaState.unavailable_reason` (41);
  `DATA_UNAVAILABLE_REASON_V1_CHECK_VERSION_UNSUPPORTED` (3) with
  `V1JudgeSnapshotV1.material_check_version` (9);
  `MinerEscalationState.extensions` (15).
- See `docs/V1_AUDIT_MATERIAL.md`.

## v0.7.0

V1 launch contract. Adds the V1 panel verification flow (`task.v1` V1 panel,
audit material, consequence, probe and wiring messages and their params,
genesis and query fields), the shared Verifier rules in `dispatch`, the V1
logprob judge with its anomaly-budget selectors, and the language-neutral
vectors under `testdata/v1` that Node, Nexus, Cortex and the SDK assert.
Protobuf changes are additive over v0.6.3. Every entry below landed between
v0.6.3 and this release.

### V1 logprob judge: selectors, missing positions, registration check (I8)

- The anomaly-budget judgment now has its own selectors,
  `PREFILL_GENERATED_TOKEN_METRICS_ANOMALY_BUDGET_V1` with
  `PREFILL_METRIC_AGGREGATE_PROOF_ANOMALY_BUDGET_V1`; a profile naming the V1
  pair is judged exactly as before I7 (SummaryV3, I5 floor).
- Missing positions use the budget first: `t(n_all)` over
  `n_all = finite + missing`, HARD_REJECT when `missing > t(n_all)`, the rest
  `t(n_all) - missing` trimmed and discounted. A Verifier lacking a value the
  Worker filled commits no sample. A zero-token output is PASS.
- `t(n)` is a published 256-entry table for `n <= 255`, `floor(n / 5)` beyond.
- The chain refuses an anomaly-budget summary out of range (mean above 1 nat,
  a tail when the budget covers every finite position) and an anomaly-budget
  profile whose averaged reject lines are unreachable.
- Vectors `task/v1_logprob_judge_v1.json` schema v2: both judgments per case
  (74 cases), `budget_table`, `range_cases`, `registration_cases`,
  `compare_cases`, the I7 recommended thresholds.

### V1 logprob judge: anomaly budget (I7)

- `docs/V1_LOGPROB_JUDGE.md` and vectors `task/v1_logprob_judge_v1.json`
  (budget `t(n)` for n = 0..300 and 9 larger values, 310 entries; 43
  leaf-to-summary-to-verdict cases). An honest output's few "cliff" positions (several nats between the
  Worker's decode and the Verifier's prefill, about 0.5% of positions on real
  models) no longer hard-reject it: a V1 panel summary caps every position's
  abs diff at 1 nat in the mean and takes p95, p99 and union JS p99 after
  dropping the `t(n)` largest values; `JudgeV1Sample` (logprob mode) discounts
  `t(n)` worst positions from the averaged metrics on its reject side only.
  Also documents the I5 short-output floor (PASS side), which had no wire
  text. No proto, domain or field changes; the legacy round summary and judge
  are unchanged.

### V1 off-chain wiring, package C: the Verifier's shared rules (`dispatch`, testdata)

- `dispatch.V1PanelValueRoot` (`TRUEOPEN_V1_PANEL_RESULT_V1`, from the metric
  summary digest) and the V1 Verifier billing rules moved from node
  `x/task/types/v1_billing.go`: `EvaluateV1VerifierBillingCheck`,
  `InputTokensWithinV1AuditTolerance`, `AudioDurationWithinHeaderTolerance`
  (`dispatch/v1_panel_verifier.go`). No proto, domain or field changes.
- New vectors, computed by the Task Keeper: `task/v1_panel_reveal_v1.json`
  (value root, schema_version 4 result signing digest framing fields 21 and
  22 after 18, result commitment) and `task/v1_verifier_billing_v1.json`.
  The C3 vectors `task/v1_panel_result_v1.json` are asserted too.
- `dispatch.ChatTemplateTimeDependent` and real chat template render vectors
  (Qwen3, Llama 3.1, Llama 3.2 on two dates), `task/v1_chat_template_render_v1.json`:
  a template that reads the clock must not be registered, and rendered bytes
  never convict in the V1 billing check.
- Shared vectors of the V1 audit material checks on a text bundle (items 2
  and 4: input, token and value evidence against the receipt's commitments),
  `task/v1_material_text_evidence_v1.json`, so a Verifier and the holding
  Task Builder reach the same pass/fail and item.
- Step-sampled recompute of a V1 panel (`docs/V1_AUDIT_MATERIAL.md`): every
  Verifier of a task checks the same raw positions, drawn with the plain
  SHA-256 prefix `TRUEOPEN_V1_STEP_SAMPLE_POSITIONS_V1` over the panel's
  `step_seed` (recorded on chain at the material lock) and the task id
  (`dispatch.V1StepSamplePositions`, vectors
  `task/v1_step_sample_positions_v1.json`); PASS/REJECT map to slot values
  0 / 1000000, an overall REJECT never maps to all zero.
### CHAINFIX1: operator environment class query and the panel step seed (`task.v1`)

- `hub.v1.MsgWithdrawModelSupport` (1-3) / `MsgWithdrawModelSupportResponse`
  (1-2), rpc `WithdrawModelSupport`: the operator or its current Cortex
  service address ends one model support declaration at once.

- Query `OperatorEnvClass` (`GET /TrueOpen/task/v1/operator_env_class/{operator_address}`,
  optional `model_id`): `QueryOperatorEnvClassRequest` 1-2,
  `QueryOperatorEnvClassResponse` 1-4 (`declared`, `state`, `height`,
  `allowed_for_model`). The chain keeps one class per operator.
- Query `V1DispatchPauses` (`GET /TrueOpen/task/v1/v1_dispatch_pauses`,
  optional `model_id`): `QueryV1DispatchPausesRequest` 1,
  `V1DispatchPauseEntryV1` 1-5, `QueryV1DispatchPausesResponse` 1-3. Lists
  the (model, environment class) dispatch pauses in force with reason and
  start height, for a dispatcher's start-up reconciliation.
- Queries for the Verifier (package C): `V1VerifierTasks`
  (`QueryV1VerifierTasksRequest` 1-2, `V1VerifierTaskEntryV1` 1-4,
  `QueryV1VerifierTasksResponse` 1-3), `V1PanelVote`
  (`QueryV1PanelVoteRequest` 1-2, `QueryV1PanelVoteResponse` 1-2) and
  `V1TaskBillingInputs` (`QueryV1TaskBillingInputsRequest` 1,
  `QueryV1TaskBillingInputsResponse` 1-4).
- Under the V1 protocol a SPEECH_TRANSCRIPTION or MULTIMODAL task is refused
  at dispatch (`DISPATCH_REJECT_CODE_V1_MODEL_V1_AUDIT_UNSUPPORTED`), and a
  model whose profiles accept one cannot set `v1_audit_material_supported`.
- `MsgSubmitReferenceVerdict.digest_mismatch_finding = 9`
  (`DigestMismatchFindingV1`: UNSPECIFIED 0, CONFIRMED 1, NOT_CONFIRMED 2) and
  `V1PanelVoteState.outage_paused_at_reveal = 19`: only an explicit
  NOT_CONFIRMED charges a non-reference seat that revealed a digest clue one
  miss. A digest clue is revealable only on a SUSPECTED_MISMATCH task with an
  attested digest.
- `QueryV1VerifierTasksResponse.seats_truncated = 4`.
- `TASK_REIMBURSEMENT_KIND_V1_MATERIAL_ATTEST = 9`: an applied item of
  `MsgBatchAttestMaterialReceipts` reimburses the Task Builder's gas by item
  index.
- `V1PanelAssignmentState` 31-33 (`step_seed`, `step_seed_height`,
  `step_seed_degraded`): the seed of the step-sampled positions shared by
  every Verifier and reference Verifier of a step-sampled task, drawn after
  the first material lock from the first two distinct proposers' beacons
  (the audit draw's rule, anchored at the lock), kept across re-uploads. The
  panel waits for it with its material locked.

### V1 off-chain wiring, package B: material-unavailable reports and per-declarer outages (`task.v1`)

- `MsgReportDataUnavailable` on a V1 task: reason required, panel seat or
  covering reference Verifier, one report per (task, reporter, stage, locked
  material); new `V1DataUnavailableReportState`, `V1DataUnavailableStageV1`
  and `EventV1DataUnavailableReported` (`task/v1/v1_wiring.proto`).
- `MsgResolveMaterialDispute` needs an open `BUILDER_UNAVAILABLE` report of
  `reporter_verifier` and the holding Task Builder.
- `REFERENCE_ARB_REASON_V1_WORKER_EVIDENCE_INVALID = 7`.
- Manual outage rows per declarer (`V1ManualOutageDeclarationState`);
  `EventManualInfraOutageUpdated` 8-9, `EventManualInfraOutageExpired` 2-3,
  `MsgSetInfraOutageResponse.declarer_expires_height = 4`,
  `QueryV1OutageClockResponse.declarations = 5`.
- `task.v1.GenesisState.v1_wiring = 120` (`V1WiringGenesisState`).
- **Semantic change, same field number**: `EventManualInfraOutageUpdated.expires_height`
  (3) is now the declarer's own row, no longer the clock's aggregate expiry.
  A subscriber that read it as "the manual outage ends here" must read
  `MsgSetInfraOutageResponse.manual_outage_expires_height`, the clock, or
  `QueryV1OutageClockResponse.declarations` instead.
- Audit round 1: `V1DataUnavailableReportState` 12-13 (excuse and outage at
  report time), `V1HolderDisputeStatsState`, `V1WiringGenesisState` 3,
  `EventV1HolderDisputeCounted`, query `V1MaterialHolderStats`.

### ADR-0047 v4.0 domain-tag V2 bumps, MediaCAS TVP2 / CASAuthV2, and validation guards (`dispatch`)

Breaking preimage/output generation bumps and validation guards across ADR-0047
fast-track and multimodal MediaCAS primitives (see
`docs/MULTIMODAL_CAS_ASR_IVC4_V1.md` and
`dispatch/testdata/multimodal_adr0047_vectors_v1.json`):

- **KC-AEAD V2 domain tags (`R2-NW-02`, `W-6`, `S-7`)**: bump
  `EncryptSegmentOpeningKCAEAD` and `DecryptSegmentOpeningKCAEAD` HKDF info
  prefixes to `DomainKCAEADKeyV2 = "TRUEOPEN_KC_AEAD_KEY_V2"` and
  `DomainKCAEADNonceV2 = "TRUEOPEN_KC_AEAD_NONCE_V2"`, binding `segmentDigest`
  into key, 96-bit nonce, and associated data. Legacy `V1` constants are
  retained only as deprecated identifiers.
- **DLEQ fault proof V2 domain tag (`R2-NW-02`, `S-10`, `W-7`)**: bump
  `computeDLEQChallenge255` (`ProveDLEQDecryptionFault` /
  `VerifyDLEQDecryptionFault`) to `DomainDLEQProofV2 = "TRUEOPEN_DLEQ_FAULT_V2"`,
  binding `secp256k1` generator `G`, `segmentDigest`, and `partyIdx` alongside
  `(recipientPub, ephPub, sharedPt, A1, A2)`, and enforcing upfront
  `SHA-256(Ciphertext) == CiphertextSHA256` verification.
- **Disjoint 5-party draw (`W-6`)**: `DrawJointFiveParty` and
  `DrawJointFivePartyDistinctOperators` exclude drawn Provers `{P1, P2}` from
  the Verifier Panel pool `{V1, V2, V3}` in addition to excluding the Worker,
  requiring at least 5 distinct eligible participants.
- **2D-MST zero-work & unit-price rate-cap guards (`W-2`, `S-15`)**: reject
  leaves/subtrees with `FeeMicro > 0 && AuditWorkTokens == 0`
  (`ErrMSTZeroWorkPaidLeaf`), bind proof verification to externally committed
  leaf counts (`VerifyMST2DCommittedProof`), and add 128-bit overflow-safe
  `ValidateMST2DLeafRateCap` (`ErrMSTLeafExceedsUnitPriceCap`) enforcing
  `FeeMicro <= maxUnitPriceMicroPerWorkToken * AuditWorkTokens`.
- **H+2 verified stratified audit seed & draw (`W-3`)**: add
  `DeriveEpochAuditSeed` and `DrawVerifiedEpochStratifiedWorkOffsets`,
  internally enforcing `voucherCommitHeight > 0`,
  `beaconHeight >= voucherCommitHeight + 2` (`MinAuditBeaconLeadBlocks`),
  non-empty `chainID`, and non-zero `rawBeacon` without trusting a
  caller-supplied `verified` flag.
- **Consensus-compatible verification deadline scaling (`W-8`, `R2-NW-02`)**:
  `ComputeScaledVerifyDeadlineBlocks` preserves `df59314` consensus behavior
  for `baseBlocks == 0` (normalized to `1`) while computing exact `big.Int`
  `ceil(3.5 * baseBlocks * workUnits / baselineWorkUnits)` bounded by
  `MaxScaledVerifyDeadlineBlocks = 17_280` (never `math.MaxUint32`);
  `ComputeScaledVerifyDeadlineBlocksChecked` strictly rejects `baseBlocks == 0`
  with `ErrInvalidVerifyDeadlineWindow`.
- **MediaCAS `CASAuthV2` & `TVP2` asymmetric streaming envelopes (`NX-S5`, `R2-NW-03`, `CX-F3`)**:
  add `DomainCASParticipantAuthV2 = "TRUEOPEN_CAS_AUTH_V2"`
  (`HeaderCASAuthVersion = "X-TrueOpen-Cas-Auth-Version"`, value `"2"`) binding
  `chainID`, `targetHost`, HTTP `method`, HTTP `path`, `kind`,
  `objectPlainSHA256`, `taskID`, `role`, 33-byte `recipientCompressedPub`, and
  `unixSec` within `DefaultCASAuthMaxSkewSec = 300` (max `900`); export
  canonical `TVP2` single-shot (`alg=0x01`) and 4 MiB chunked streaming
  (`alg=0x02`) constants/helpers, `IVC4` / `ASR1` RFC 6962 Merkle helpers, and
  deterministic cross-language golden vectors.

### Inline offer input (`nexus.v1.DispatchOfferV1`, `dispatch`)

- Add `DispatchOfferV1.inline_input` (3, bytes): a Builder may send the input of
  a `TEXT_GENERATION` or `CHAT` order with the offer, so the Worker starts
  without the post-accept input request and response. Field 4 and the name
  `inline_input_media_type` are reserved (an unreleased draft used them). No
  signing preimage changes; an offer without the field is byte for byte the
  offer of earlier releases.
- **A decoder built before this release refuses an offer that carries the
  field** (strict decode, unknown field 3): its stream ends and the ticket times
  out against the Worker. The field is therefore negotiated per stream and off
  by default. A Cortex declares it on the `DispatchStream` call with the HTTP
  request header `Trueopen-Dispatch-Inline-Input-Max-Bytes: <bytes>`
  (`dispatch.InlineInputCapabilityHeader`, `ParseInlineInputCapability`,
  `FormatInlineInputCapability`); a Builder sends `inline_input` only on a
  stream that declared it and never above the declared count. A Builder that
  does not know the header ignores it.
- **Upgrade order and switches.** wire first; then every Cortex (setting
  `dispatch.inline_input_max_bytes`, default 0 = declare nothing); the Builder
  last (`dispatch.inline_input_max_bytes`, default 0 = send nothing;
  recommended 262144). Turning either side to 0 turns the feature off. No step
  breaks a peer that was not upgraded: an un-upgraded Cortex declares nothing
  and gets the earlier offer bytes; an un-upgraded Builder ignores the header.
- Bounds: `dispatch.MaxInlineInputBytes` = 524288 (protocol ceiling, enforced by
  the strict decoder), `dispatch.RecommendedInlineInputMaxBytes` = 262144. The
  frame bound is unchanged (`MaxMessageBytes`); an inline offer fits it.
  `dispatch.InlineInputTaskType` names the order types that may carry it and
  `dispatch.VerifyInlineOfferInput` checks the bytes against `input_hash` and
  `input_size_bytes`.
- **Who sees a prompt changes.** With inline input, the plaintext of a text
  order reaches every declared Worker the order is offered to (normally the
  first candidate; after an accept timeout or a reject, the next one too), not
  only the Worker whose accept the Builder took. Image, video, speech and
  multimodal inputs are never sent inline.
- A Builder answers a late accept of an inline ticket with a `DispatchRevokeV1`
  (`reason` `RBF`, the registry's only value) so the Worker stops the inference
  it started and returns the slot. `DispatchRevokeV1` and its registry are
  unchanged.
- See `docs/PHASE1_CONTRACT.md`, "Inline offer input".

### Worker bond against the order (`hub.v1`)

- Add `ServiceParamsV1.worker_bond_order_value_multiple` (29). With k > 0 a
  Worker serves an order only when its bond in force is at least k times the
  order's `order_value` (`worker_max + verify_max`); the dispatch record of any
  other winner is refused as winner ineligible (BOND_INSUFFICIENT). A
  `LIABILITY_EXHAUSTED` reject of such an order holds, and a TIMEOUT attempt of
  such a member is not counted as a reject. Zero (the default) leaves the rule
  off; the upgrade `v0.6.9-worker-bond-multiple` writes the design value 400.
  The field is framed for every body, so this changes the
  `TRUEOPEN_HUB_PARAMS_V2` commitment; `shared/params_v1.json` is regenerated.
  See `docs/PHASE1_CONTRACT.md`, "Funds, delayed actions and takeover".

### Offer-stage input read (`nexus.v1` semantics, no schema change)

- A `DispatchInputRequestV1` whose `dispatch_accept_digest` is ZERO32 asks for
  the order's input before the ticket is answered. The Builder serves it for
  the ticket out to the signer of an image, video or speech order, within its
  input bound, before the accept deadline, at most three times per ticket,
  with the usual signed `DispatchInputResponseV1` chunks. The Worker refuses an
  input whose full request it cannot build (its rules or its checker's)
  `INVALID_TICKET`, counted against no one; a Builder ends an order after
  `input_refusal_limit` such refusals of Workers that read its input, before
  anything reaches the chain. No message, field, domain or digest changes;
  `task/dispatch_offer_input_read_v1.json` (new) publishes a signed request and
  the rules. See `docs/PHASE1_CONTRACT.md`, "Offer-stage input read".

### Speech generation (`shared.v1`, `nexus.v1` comments)

Text-to-speech profiles, served and audited as image and video profiles are
(runtime class `DIFFUSION_STEP_SAMPLE_V1`, anchor commitment schema version 3,
whole-file delivery, Verifier panel). The rules that differ are in
`docs/ANCHOR_SPEECH_GENERATION_V1.md`. Additive: no message, field, domain or
parameter changes, and no published digest changes.

- Add `TaskType.TASK_TYPE_SPEECH_GENERATION` (8), accepted only by profiles of
  runtime class `DIFFUSION_STEP_SAMPLE_V1`, and reserve
  `TaskType.TASK_TYPE_AUDIO_GENERATION` (9), which no profile accepts. The
  generation params canonical JSON writes the former as `"SPEECH_GENERATION"`.
- A speech order's input is a JSON object of `phonemes`, `voice` and `seed`;
  its W names an input length tier of a registry entry of `kind` `speech`; the
  delivered file is a canonical 16-bit PCM WAV uploaded as `audio/wav`; the
  file leaf uses the `AUD1` prefix in a tree sized by the file's sample count.
- Sampling, the opening and the panel verdict table are unchanged. A speech
  checker recomputes the whole order and does not read the two recorded
  sample values.
- `task/anchor_speech_v1.json` (new): a speech registry entry and its model
  id, input cases, checker requests and refusals, canonical WAV cases, file
  audit paths and the generation params of a speech order.

### Shielded pool (`shield.v1`, `shield.module.v1`, `nexus.v1`)

Adds the privacy shielded pool protocol, Groth16 (BN254) proof binding domains,
two-stage Poseidon note commitment contract, and unauthenticated Builder relay
RPCs (`docs/SHIELDED_POOL_CONTRACT_V1.md`).

Module, parameters, state and genesis (`shield/module/v1/module.proto`, `shield/v1/params.proto`, `shield/v1/shield.proto`, `shield/v1/genesis.proto`)

- Publish `shield.module.v1` and `shield.v1` in `release/packages.json` and
  enforce descriptor import boundaries (`shared` leaf; `task` does not reach
  `shield`; `shield` does not reach `hub` or `nexus`).
- Add `ShieldParamsV1` (`shield_paused`, `shield_denominations`,
  `shield_root_history_blocks`, `shield_min_note_age_blocks`,
  `shield_pool_cap`, `shield_deposit_cap_per_address`, `shield_relay_fee_max`,
  `max_encrypted_memo_bytes`, `max_shield_refund_inserts_per_block`,
  `proof_verify_gas_cost`, `tree_insert_gas_cost`), framed under
  `TRUEOPEN_SHIELD_PARAMS_V1`.
- Add `ShieldCircuitKindV1`, `ShieldCircuitStatusV1`, `ShieldProofSystemV1`,
  `ShieldCircuitRecordV1`, `ShieldTreeState`, `ShieldRefundProvenanceV1`,
  `ShieldInsertedLeafV1`, `ShieldNoteLeafV1`, `ShieldRootHistoryEntryV1`,
  `ShieldNullifierEntryV1`, `ShieldDepositorTotalV1`,
  `ShieldSessionRefundStateV1`, `ShieldPendingRefundV1`, and `GenesisState`.

Messages, queries, events and Builder relay (`shield/v1/msg.proto`, `shield/v1/tx.proto`, `shield/v1/query.proto`, `shield/v1/event.proto`, `shield/v1/shield_event.proto`, `shared/v1/event.proto`, `nexus/v1/shield_relay.proto`)

- Add `shield.v1.Msg` RPCs with canonical `trueopen/x/shield/*` Amino names:
  `UpdateShieldParams`, `UpdateShieldCircuitStatus`, `DepositShield`,
  `CreateShieldedSession`, `DepositShieldedSession`, `MergeSplitShield`, and
  `WithdrawShield`.
- Add `shield.v1.Query` RPCs (`Params`, `PoolStatus`, `Note`, `Notes`,
  `MerkleProof` with optional `at_leaf_count`, `Nullifier`, `RootHistory`,
  `Circuit`, `Circuits`, `DepositorTotal`), registering paginated selectors
  `/shield.v1.Query/Circuits` and `/shield.v1.Query/Notes` under
  `TRUEOPEN_QUERY_SELECTOR_V1` and adding `proto/shield/v1/query.proto` to
  OpenAPI generation and REST bytes projection.
- Register `ProtocolEventCodeV1` codes `200..207`, `ShieldProtocolEventPayloadV1`,
  and `shield.v1.ShieldEventService/SubscribeShieldEvents`.
- Add `nexus.v1.ShieldRelayService` with typed `ShieldRelayStatusV1` responses
  (`GetShieldRelayPolicy`, `RelayCreateShieldedSession`,
  `RelayDepositShieldedSession`, `RelayMergeSplitShield`, `RelayWithdrawShield`).

Domains and vectors

- Register `TRUEOPEN_SHIELD_PARAMS_V1`,
  `TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1`,
  `TRUEOPEN_SHIELD_DEPOSIT_SESSION_BINDING_V1`,
  `TRUEOPEN_SHIELD_MERGE_SPLIT_BINDING_V1`,
  `TRUEOPEN_SHIELD_WITHDRAW_BINDING_V1`, and `TRUEOPEN_SHIELD_REFUND_SALT_V1`
  (binding `circuit_version` and spend-side encrypted memos in all four proof
  binding domains).
- `shared/params_v1.json`: add `shield_params_v1`.
- `shared/query_page_v1.json`: add RPC and selector vectors for
  `/shield.v1.Query/Circuits` and `/shield.v1.Query/Notes`.
- `shield/shield_pool_v1.json`: publish binding-hash, 253-bit BN254 Fr
  projection, refund-salt, jointly valid canonical-Fr shielded owner proof,
  circomlib Poseidon note/nullifier/Merkle, and Fr modulus boundary vectors.

### Isolated sessions (funding and refund separation)

An isolated session separates the funding source and refund target from the
one-time session owner key, allowing orders and dispatch to keep their existing
wire shape while funding enters through a typed funder and exits to an immutable
refund target.

Parameters and state (`task/v1/params.proto`, `task/v1/session.proto`, `task/v1/genesis.proto`)

- Add `SessionFunderKindV1`, `SessionRefundKindV1`, `SessionFunderV1` and
  `SessionRefundTargetV1` (with `oneof destination` so account refunds omit
  `note_commitment` in canonical REST JSON and shielded note refunds carry a
  32-byte `HASH32_LOWER_HEX` commitment).
- Add `StreamState.funder` (27) and `StreamState.refund_target` (28), both
  absent on public sessions and immutable once set on an isolated session.
- Add `IsolatedSessionParamsV1` (`isolated_session_enabled`,
  `isolated_session_funder_types`, `isolated_session_admin_reserve`) as
  `TaskParamsV1.isolated_session` (14). The `TRUEOPEN_TASK_PARAMS_V1` frame
  follows `TaskParamsV1.schema_version`: schema version 1 bodies frame fields
  1-13 and keep all previously published commitments unchanged, and schema
  version 2 bodies frame fields 1-14.
- Add `GenesisState.isolated_owner_accounts` (104) to persist the set of
  bank-restricted one-time owner accounts across session close, history pruning
  and genesis export/import, preventing same-chain owner proof replay.

Messages, events and signing domain (`task/v1/msg_session.proto`, `task/v1/tx.proto`, `task/v1/event.proto`, `task/v1/dispatch_event.proto`)

- Add `MsgCreateIsolatedSession` (`trueopen/x/task/MsgCreateIsolatedSession`),
  `MsgCreateIsolatedSessionResponse`, and `Msg.CreateIsolatedSession`.
- Add `EventSessionCreated.funder` (4), `refund_target` (5) and `admin_reserve`
  (6); add `EventSessionDeposited.funder` (5); add
  `EventSessionWithdrawEffective.refund_target` (5).
- Register `TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1`, binding the one-time
  owner public key, `keccak256(uncompressed[1:])[12:]` address, funder, refund
  target, initial builder, initial deposit, admin reserve and the optional
  `session_key` grant (presence, delegate address, expiry height and spend cap).

Vectors

- `shared/params_v1.json`: keep `task_params_v1` and `task_params_v1_fee_rule_2`
  (both schema version 1) byte-for-byte unchanged, and add
  `task_params_v1_isolated_session` (schema version 2) framing field 14.
- New `task/isolated_session_owner_proof_v1.json`: account-funded (with session
  key) and shielded-pool-funded (without session key) owner key possession proof
  vectors with strict low-S compact secp256k1 signatures, replay, tamper,
  same-chain reuse, uint64 overflow and REST refund-target cases.

## v0.6.3

### Image and video generation: anchor commitment schema version 3

Contract for diffusion profiles, verified by the anchor audit with commitment
schema version 3: the Worker commits to every denoiser output and to the
delivered file, and a Verifier panel recomputes two sampled steps. The full
rules are in `docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md`. Everything is
additive: text profiles, their tasks and every published digest are
unchanged, and no parameter is added.

Profiles (`shared/v1/model_profile.proto`, `shared/v1/evidence.proto`)

- Add `TaskType.TASK_TYPE_VIDEO_GENERATION` (7). `IMAGE_GENERATION` (5) and
  `VIDEO_GENERATION` are accepted only by profiles of runtime class
  `DIFFUSION_STEP_SAMPLE_V1`; text profiles keep `TEXT_GENERATION` and `CHAT`.
- A diffusion profile takes fixed values for the text-only fields: judgment
  `IVC_STEP_SAMPLE_V1`, canonical encoding `RAW_FILE_SHA256_V1`, an empty
  aggregate proof version, `required_top_k` 0, UNSPECIFIED token scope and
  numeric scale, metric and include/require flags false, zero thresholds.
- `commitment_schema_version` 3 of `WORKER_ANCHOR_OPENING` is the only
  requirement of a diffusion profile; its `registration_hash` is required and
  is the step checker's model id of one registry entry, the SHA-256 of the
  checker canonical JSON of `[env_class_id, entry]`.
- A new profile version keeps the runtime class of the model's previous
  version.
- Register `TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1` for
  `DiffusionModelProfileManifestV1`: the V4 blocks without output decoding
  and parsers, plus `ivc_registry`. `docs/MANIFEST_RETRIEVAL_V1.md` selects
  the manifest domain by runtime class and fetches the registry, and the
  scheduler tables and challenge references its entry names by relative
  path, under the same downloader rules, each checked against its SHA-256.

Orders, receipts and delivery

- The order's `max_output_tokens` is the chosen spec's work units W; price,
  reservation, timeout and liability follow W. Decoding parameters take fixed
  neutral values and `max_output_duration` is W x 10 ms. The input is a
  four-member JSON object (`prompt`, `negative_prompt`, decimal-string
  `seed`, integer `guidance_milli`) with an ordered list of rejection rules.
  The spec must also match the task type (no frames for an image, frames for
  a video); the checker request built from chain facts and input is never
  hashed, so its JSON form is free.
- A version-3 receipt carries the delivered file's SHA-256 as `output_hash`,
  `output_leaf_count` 1, W as `generated_token_count` and the step checker's
  Merkle root as its only evidence commitment. Only a Task Builder submits
  it, after checking the file (`task/v1/msg_verification.proto`,
  `task/v1/infer_receipt.proto`).
- Add `nexus.v1.UploadTaskResultObjectHeaderV1.infer_receipt` (5) and
  `output_file_path` (6): a version-3 Worker uploads the delivered file whole
  as OUTPUT (`image/png` or `video/mp4` by task type) with its signed
  receipt and the file leaf's RFC 6962 audit path. Neither enters
  `TRUEOPEN_TASK_DATA_UPLOAD_BODY_V2`. Before the dispatch record the
  dispatch Builder accepts it only for its live attempt and holds the
  receipt until the record is accepted.
- Add `UploadTaskResultObjectResponse.output_confirmation` (4): the
  Builder's signed storage confirmation of the verified file, returned again
  on an idempotent retry. It is off-chain evidence of delivery; if no Task
  Builder submits the receipt the task still fails as a Worker timeout. The
  object stays STORED until the receipt is accepted, when the file is
  released, and the Builder serves the task's INPUT and OUTPUT to the
  members of its anchor panel rounds as well as to the user.
- `dispatch` admits `task_type` 7 when decoding a `TaskOrderV3`.

Sampling, opening and panel votes (`task/v1/anchor.proto`,
`task/v1/result.proto`, `task/v1/anchor_panel.proto`)

- A version-3 audit records the two raw 64-bit values of
  `SHA-256("IVC-SAMPLE-1" || sample_beacon || request_id)` as its positions,
  unsorted; a verifier maps them to step numbers. It always uses the
  Verifier panel and one-step sampling.
- `MsgSubmitAnchorOpening` is the whole version-3 submission: every accepted
  opening, a late one included, is recorded as the proof too and emits
  `EventAnchorProofRecorded`; its deadline is the opening plus the proof
  window, and `MsgSubmitAnchorProof` is refused. Its `anchor_commit_uri` is
  where the Worker serves the order input, so the Builders cannot block an
  audit by withholding the input.
- The docs fix the order of a member's checks: input, request, opening file,
  opening and structure, the two sampled steps, frames, the receipt's
  `output_hash` against the committed file hash, the delivered file and its
  encoding. A missing delivered file never stops the step checks, so
  GATEWAY_FILE and ENCODING_ENV abstentions always follow passed steps.
- Readers that rely on `env_class` check that `env_class_id` is its checker
  canonical JSON hash.
- `task/v1/params.proto` documents the panel-mode checks a version-3 order
  needs whatever the audit mode: `anchor_panel_size` 1..15, the threshold
  ceil(2 x size / 3), `anchor_panel_vote_window_blocks` at least 2 and a
  `cleanup.task_terminal_summary_retention_blocks` longer than the longest
  life of a panel audit.
- Add `AnchorAbstainReasonV1` (ENCODING_ENV, GATEWAY_FILE, REQUEST_INVALID)
  and `abstain_reason` on `ProofVerdictResultV1` (5), `AnchorPanelVoteState`
  (5) and `EventAnchorPanelVote` (5). A version-3 reveal may be NO_VERDICT
  with a reason (an abstention, counted toward no side, paid no seat and
  released without jail-clear or penalty-recovery credit), and
  a version-3 REJECT may mark a position NO_VERDICT. Version-3 position
  entries may repeat a value and are matched entry by entry.
- `TRUEOPEN_PROOF_VERDICT_RESULT_V1` appends `uint32_be(abstain_reason)` only
  for an abstention; every other verdict keeps its eight-field preimage and
  digest.

Vectors

- `task/anchor_diffusion_v1.json` (new): registry model ids, input cases,
  checker requests, sample positions and step mapping edges, file audit paths
  and the fixed generation parameters of an image and a video order.
- `hub/model_profile_diffusion_v1.json` (new): a diffusion profile from model
  id through evidence schema, manifest and projection to registration digest.
- `task/anchor_panel_round_v1.json`: a version-3 REJECT with an unjudged
  position and an abstention.
- `tools/verify-fixtures` recomputes all of them independently.

### Dispatch weight rule 2, performance counters and stakeless admission

Contract for a second dispatch weight rule and for admitting nodes without a
service bond. Both are governed one-way switches in a new Hub params group and
are frozen into each candidate pool snapshot on activation, so a snapshot is
always read under the rule it was built with. With both switches at their
defaults (rule 1, stakeless admission off) weights and admission are unchanged;
the dispatch record change below applies regardless.

Several preimages are revised in place under the before-genesis rule of
`VERSIONING.md`; each is listed under "Commitment change" below. Node and
Nexus move to this release at the same upgrade height.

Parameters (`hub/v1/params.proto`)

- Add `HubParamsV2.dispatch_weight` (17) and `DispatchWeightParamsV1`
  (fields 1-36): the two switches `weight_rule_version` and
  `stakeless_admission`, the score floor, Worker and Verifier performance
  weights, day length and smoothing, newbie and seniority thresholds, penalty
  factors and recovery units, the collision window, the in-flight cap and slot
  share for nodes with no bond, idle thresholds and per-block work limits.
- `performance_day_blocks` may be changed by governance. The update records a
  new `PerformanceDayBaseState`, so the change height starts a new day (a
  change on a day's first block keeps that day's number), day numbers stay
  continuous with no empty day and existing day slots are kept.
- `shared/params_v1.json` frames the new group in the `hub_params_v2` vector
  with the values the upgrade writes; the preimage, digest and leaf accounting
  are recomputed. The group has no unset state, because counting runs from the
  upgrade under rule 1. Its values are starting points that governance
  calibrates; the vector uses them as conformance examples.
- **Commitment change:** `TRUEOPEN_HUB_PARAMS_V2` frames field 17 for every
  body, so the `hub_params_v2` digest changes. The Hub keeps no historical
  parameter bodies: the upgrade recommits the current body under the next
  `params_version` and emits `EventHubParamsUpdated`. A reader that verifies a
  hash published before the upgrade keeps the earlier encoder for it.

Candidate pool (`hub/v1/candidate_pool.proto`, `hub/v1/dispatch.proto`)

- Add `CandidatePoolSnapshotState.weight_rule_version` (19),
  `stakeless_admission` (20) and `score_floor_ppm` (21), frozen on activation
  so a later parameter change cannot alter weights a challenge recomputes.
  READY headers leave them zero. `CandidatePoolSnapshotViewV1` exposes the
  three as fields 15-17, which Builders read to group the drawn order.
- Under weight rule 2 a Verifier `TaskCandidateFactState` freezes
  performance method version 2: `performance_score_snapshot_ppm` is the
  member's `verifier_performance_ppm` and `candidate_jail_factor_snapshot_ppm`
  carries its `verifier_penalty_factor_ppm`.
- Add `CandidateProfileWeightInputV1.bucket_id` (6),
  `worker_performance_ppm` (7) and `verifier_performance_ppm` (8): the
  member's performance bucket and its scores frozen at capture.
- Add `CandidateWeightInputsV1.worker_penalty_factor_ppm` (10),
  `verifier_penalty_factor_ppm` (11) and `staked` (12). Under rule 2 the
  per-duty penalty factors replace `candidate_jail_factor_ppm`; `staked`
  selects the dispatch class when stakeless admission is on.
- Add `dispatch.PartitionOrder`: regroups a drawn order by class, bonded
  members first, keeping draw order inside each class.
- Add `dispatch.CandidateWeightV2` and `dispatch.StakeCapMultiplier` (3): the
  rule 2 weight the Keeper and every dispatch Builder compute bit for bit, with
  full-width stake products and a floor at each step. `task/dispatch_v1.json`
  adds `candidate_weight_v2` (no bond, partial, equal and above the reference
  bond, the cheat factor, the minimum weight of 1, bonds and references beyond
  64 bits, and every rejected input) and `partitioned_weighted_order`.
- The Verifier score of a profile entry follows the bucket's verification
  mode: verification capability in a logprob bucket, audit capability in an
  anchor-audit bucket. Bucket member counts use the same rule.
- An activated header written before this release reads rule 1 and the score
  floor after the upgrade, never 0. `CandidatePoolSnapshotMemberViewV1`
  documents when `candidate_weight` is zero; under rule 2 an eligible member's
  weight is at least 1.

Performance and penalty state (`hub/v1/performance.proto`, new)

- Add `PerformanceCounterState` (7 day slots per node, bucket and duty, plus
  30 reliability slots for Verifiers), `PerformanceOperatorState`,
  `PerformanceBucketTotalsState`, `PerformanceBuildBucketState`,
  `PenaltyState`, `JailMigrationCursorState`, `CandidateSlotWaitlistState`,
  `CandidateSlotUnstakedBySeqEntry`, `CandidateSlotSeqState` and
  `PerformanceDayBaseState`.
- `PerformanceOperatorState.last_accept_offset_used` (10): one accept offsets
  at most one NO_CAPACITY reject inside the collision window.
- Export all of them in `hub/v1/genesis.proto` fields 111-120. The allocation
  order of slots held without a bond and the day numbering anchor cannot be
  rebuilt from other state, so they are exported rather than derived.
- Add `TaskLiabilityReservationState.audit_panel` (12), which selects the
  penalty recovery units a released anchor-audit duty earns.
- Register `TRUEOPEN_PERF_BUCKET_V1` (`H_FIELDS_V1` over `model_id`,
  `Uint32BE(resource_tier)`, `Uint32BE(verification_mode)`), with a vector in
  `hub/hub_keeper_domains_v1.json`.

Dispatch (`task/v1/dispatch.proto`)

- Add `DISPATCH_REJECT_REASON_V1_LIABILITY_EXHAUSTED` (5). The chain checks the
  claim at record height and counts the reject only when it does not hold.
- Add `DISPATCH_WINNER_INELIGIBLE_REASON_V1_UNSTAKED_INFLIGHT_FULL` (5).
- Add `DispatchAttemptV1.reject_reason` (7), copied from the Worker's signed
  reject; required for a REJECTED attempt and UNSPECIFIED otherwise. Add
  `DISPATCH_REJECT_CODE_V1_REJECT_REASON_INVALID` (39) for a mismatch.
- `DispatchAttemptV1.timeout_tier_or_zero` changes meaning: for a TIMEOUT
  attempt it now carries the wait actually applied, in milliseconds, instead
  of an RTT tier. Records signed before the upgrade height hold tiers; a
  reader tells the two apart by the height the record was accepted at.
- Add `DispatchRoundV1.pass` (5). With stakeless admission a Builder
  dispatches in passes: 1 = bonded members with period quota left, 2 = bonded
  members whose quota is used up, 3 = members with no bond. Passes never
  decrease across rounds, ranks increase strictly within a pass and never
  repeat in a record, and each round's roster holds only members of its pass.
  Zero otherwise.
- **Commitment change, coordinated cutover:** `DispatchAttemptV1.reject_reason`
  and `DispatchRoundV1.pass` are framed in every record, zero included, and
  `schema_version` stays 1. The revised preimages are
  `TRUEOPEN_DISPATCH_RECORD_V1`, `TRUEOPEN_DISPATCH_RECORD_ENTRY_V1` and the
  `TRUEOPEN_NEXUS_BUILDER_SYNC_V1` signatures over requests that carry
  records; the batch digests in `task/dispatch_v1.json` that cover records are
  recomputed, and the record and Builder sync vectors are re-signed. From the
  upgrade height the chain verifies only the new encoding: a Builder must sign
  with it from that height, and a record signed earlier no longer verifies, so
  it cannot back a compensation rebuttal or a double dispatch challenge after
  the upgrade. On a network with retained data, a compensation claim against
  a record signed before the upgrade can be rebutted only before that height.

Anchor audit panel (`task/v1/anchor.proto`, `task/v1/anchor_panel.proto`)

- Add `AnchorPanelRoundState.member_min_stake_met` (13), frozen at the draw
  from each member's candidate fact, and `reject_unbacked` (14). A REJECT
  quorum stands only when at least two of the members revealing REJECT met the
  task's minimum stake snapshot; otherwise the round closes as NO_VERDICT. A
  PASS quorum has no such condition. Rounds drawn before the field existed
  have an empty list and count every member as meeting it.
- Add `EventAnchorPanelRoundClosed.reject_unbacked` (5).

Events and queries (`hub/v1/event.proto`, `hub/v1/query.proto`)

- Add events 146-150: `EventPenaltyChanged`, `EventCandidateSlotWaitlisted`,
  `EventCandidateSlotEvicted`, `EventJailMigrated`, `EventServiceAutoExited`,
  with `CandidateSlotWaitReason`, `CandidateSlotEvictReason` and
  `PenaltyTriggerV1`, the fault class or recovery that changed a penalty.
  `CandidateSlotEvictReason` is OUTBID, IDLE or BOND_LOST (3): a holder
  whose bond fell to zero while the holders with no bond already filled
  their share is replaced too.
- Add queries `PerformanceCounter`, `PerformanceScorePreview`,
  `PerformanceBucketTotals`, `PerformanceBucketID`, `PenaltyState` and the
  paginated `CandidateSlotWaitlist` and `PerformanceScores`, the latter listing
  every counter row with its item scores and penalty factor. Both are
  registered in the query selector with page vectors. The counter and bucket
  totals responses carry `current_day`, the day number a reader filters ring
  slots by, since `performance_day_blocks` can change.
- Register protocol event codes 146-150 in `shared.v1.ProtocolEventCodeV1`.

### Node inventory report

Display-only GPU inventory, reported by Cortex and served by Builders. No chain
state, message or upgrade.

- Add `IngressAPI.ReportNodeInventory`, `ListNodeInventories` and
  `GetNodeInventory`, with `NodeInventoryReportV1`, `GpuDeviceV1`,
  `NodeInventoryEntryV1`, `BuilderNodeViewV1` and `NodeInventoryKeyStatus`.
- Register `TRUEOPEN_NODE_INVENTORY_REPORT_V1` (current service key signature
  over the report) and `TRUEOPEN_GPU_UUID_V1` (hashed GPU UUID for counting a
  shared card once).
- Add `dispatch.GPUUUIDHash` and `dispatch.ValidateNodeInventoryReport`, the
  signing projection, a signed vector and `task/node_inventory_v1.json`.
  See [docs/NODE_INVENTORY_REPORT.md](docs/NODE_INVENTORY_REPORT.md).

### Fee rule 3: routing fee and model revenue

Fee rule 3 (`PHASE0_PER_OUTPUT_TOKEN_V3`) adds two charges the user pays on top
of the order: a routing fee to the Builder that recorded the task and a model
revenue to the address that registered the model. Each is a rate in basis points
of the inference charge and is credited with the task, never held for a Worker
batch. A task admitted under fee rule 2 pays neither and keeps its plan hash.

Parameters (`task/v1/params.proto`)

- Add `TaskFeeParamsV1.routing_fee_bps` (8) and `model_revenue_bps` (9), each
  at most 10000.
- The `TRUEOPEN_TASK_PARAMS_V1` frame of the fee section now follows the body's
  own `fee_rule_version`: a version 2 body frames fields 1-7 and keeps the
  commitment it was published with, and a version 3 body frames fields 1-9.
  `tools/verify-params-fixture` checks the fixture against that rule.

Admission (`task/v1/session.proto`, `task/v1/msg_assignment.proto`)

- Add `TaskBudgetState` fields 19-24: `routing_fee_bps_snapshot`,
  `model_revenue_bps_snapshot`, `routing_fee_max`, `model_revenue_max`,
  `routing_fee_payee`, `model_revenue_payee`.
- `max_fee` must also cover `routing_fee_max = floor(worker_max * routing_fee_bps
  / 10000)` and `model_revenue_max = floor(worker_max * model_revenue_bps /
  10000)`. Neither is part of `order_value`. The rates are the ones in force at
  admission, so an order signed before a rate increase must reserve for the
  higher rate to be admitted after it.

Settlement (`task/v1/settlement.proto`)

- Add `SettlementPlanV1` fields 20-28 (`worker_verify_share_gross`,
  `worker_verify_share_maintenance`, `unpaid_seat_total`, `routing_fee_bps`,
  `routing_fee_payee`, `routing_fee`, `model_revenue_bps`,
  `model_revenue_payee`, `model_revenue`) and the matching
  `TaskSettlementState` fields 29-37. A fee rule 2 plan keeps them zero or empty.
- Add `TaskSettlementState.worker_net_held_for_batch` (38).
- Register `TRUEOPEN_SETTLEMENT_PLAN_V2` for fee rule 3 plans: the 19
  `TRUEOPEN_SETTLEMENT_PLAN_V1` fields followed by fields 20-28.
  `TRUEOPEN_SETTLEMENT_PLAN_V1` stays the domain of fee rule 2 plans.
- Add `SettlementItemKindV1` and `SettlementItemV1`, the per-category list of
  where every amount of a settled task went. It is derived from the plan and is
  not hashed. `QuerySettlement` serves it until the task is compacted; after
  that the settled event is the record, and the plan of a kept response can be
  checked against `TaskTerminalSummaryState.settlement_plan_hash`.

Event and query

- Add `EventTaskSettled.fee_rule_version` (13) and `items` (14).
- Add `QuerySettlementResponse.items` (3).

Vectors

- `shared/params_v1.json`: `task_params_v1` is now a fee rule 3 body, so its
  commitment changes. The new `task_params_v1_fee_rule_2` is a fee rule 2 body
  whose digest is the one previously published.
- `task/round_settlement_v1.json`: add `settlement_plan_v2` and reject rows for
  fee rule 2 plans that set fields 20-28.
- New `task/revenue_split_v1.json`: admission maxima, and the settlement items
  of fee rule 2 and fee rule 3 plans.

### GLM-4.7 parser vectors

- Add `parser/reasoning_glm47_v1.json` and `parser/tool_call_glm47_v1.json`
  and the GLM-4.7 sections of docs/REASONING_PARSER_V1.md and
  docs/TOOL_CALL_PARSER_V1.md. Fixtures and documentation only.

## v0.6.2

### Proof verdict as a revealed verification result

A round of the anchor-audit panel uses the commit and reveal messages of a
verification round.

- Add `ProofVerdictResultV1` (opening hash, proof hash, PASS / REJECT /
  UNAVAILABLE, position verdicts).
- Add `ResultReceiptV3.proof_verdict` (20) and `ResultReceiptState.proof_verdict`
  (20). Absent on every logprob round. `VerifyCommitV1` and the
  `TRUEOPEN_RESULT_COMMITMENT_V3` preimage are unchanged: on a panel round
  `verifier_value_root` is the new digest below.
- Register the domain `TRUEOPEN_PROOF_VERDICT_RESULT_V1` and publish proof
  verdict, commitment, commit signing and reveal signing vectors.

### Two-step sampling of the anchor audit

Both new parameters are zero by default and no existing Profile is affected. The
flow is used only by tasks of a Profile whose `WORKER_ANCHOR_OPENING`
requirement carries `commitment_schema_version = 2`. Specification:
`docs/ANCHOR_TWO_STEP_SAMPLING_V1.md`.

- Add `MsgSubmitAnchorCommitmentList` and its response: the winner Worker of a
  selected task records the hash of its per-row commitment list. The first
  accepted message is final; the positions are drawn from block beacons
  produced after it.
- Add `AnchorAuditState` fields 80-89 (`sampling_mode`, `list_deadline_height`,
  `commitment_list_hash`, `commitment_list_size_bytes`, `commitment_list_uri`,
  `commitment_list_height`, `position_beacon_first_height`,
  `position_beacon_last_height`, `position_beacon`, `positions_height`).
  Fields 76-79 stay free.
- Add `VerificationParamsV1.anchor_list_window_blocks` (42) and
  `anchor_position_beacon_blocks` (43).
- Add `DeadlineKindV1` ANCHOR_LIST (23) and `AnchorTimeoutReasonV1`
  LIST_DEADLINE (5). No new `AnchorResultSourceV1` value: a missing list ends
  as TIMEOUT with its own reason.
- Add events `EventAnchorAuditSelected`, `EventAnchorCommitmentListRecorded`,
  `EventAnchorPositionsDrawn`.
- Document `commitment_schema_version` 2 of the anchor evidence requirement.
- Add the vector `task/anchor_two_step_sampling_v1.json` (list hash, aggregated
  position beacon, position draw) and regenerate `task_params_v1`:
  `TRUEOPEN_TASK_PARAMS_V1` commitments change because every field is framed.

### Verifier-panel anchor audit, late submission, batch settlement

Every new parameter is zero by default and zero
keeps today's behaviour; no message or state of this entry is used until a
network sets `anchor_audit_mode = 2` or a non-zero
`batch_settlement_period_blocks`. The validator-vote path is unchanged.

Panel audit (`task/v1/anchor.proto`, `task/v1/anchor_panel.proto`)

- Add `VerificationParamsV1.anchor_audit_mode` (18): 0 and 1 keep the
  consensus-validator vote, 2 hands a selected audit to a panel of the existing
  Verifier role. Frozen into each task at acceptance.
- Use `MsgBatchSubmitVerifyCommit` and `MsgBatchSubmitVerifyResult` for the
  signed commitment and reveal. A panel with no decision does not retry
  automatically. It settles as unverified.
- Add `AnchorPanelRoundState`, `AnchorPanelVoteState`,
  `AnchorPanelRoundKindV1` (INITIAL 1, REAUDIT 3; 2 reserved) and
  `AnchorAuditState` fields 61-75 (`audit_mode`, `panel_round`, `panel_rounds`,
  `provisional_verdict`, `provisional_height`, `publication_end_height`,
  `reaudit_requested`, `reaudit_opener`, `reaudit_fee`, `late_state`,
  `late_deadline_height`, `timeout_recorded_height`, `settlement_period`,
  `timeout_reason`, `final_height`). `panel_round` increases with every round
  opened for a task and is never reused; a panel hand-raise is the existing
  `VerifierHandraiseV1` with `verify_round` set to it.
- Use `MsgOpenChallengeRound` for the single paid challenge during publication.
- Add `AnchorResultSourceV1` values VERIFIER_PANEL (7), REAUDIT (8),
  LATE_EXPIRED (9). Value 5 stays with the content-track contract.
- Add `DeadlineKindV1` values ANCHOR_PANEL_VOTE (19), ANCHOR_PUBLICATION (20),
  ANCHOR_LATE_WINDOW (21), BATCH_SETTLEMENT (22).
- Add queries `AnchorPanelAssignments`, `AnchorAuditsUnderReview`,
  `WorkerLateSubmissions`, `VerifierAuditStanding`, `AnchorBrake`.
- Add events `EventAnchorProofRecorded`, `EventAnchorPanelRoundOpened`,
  `EventAnchorPanelAssigned`, `EventAnchorPanelVote`,
  `EventAnchorPanelRoundClosed` and `EventAnchorProvisionalVerdict`.

Timeout and late submission

- Add `AnchorLateStateV1` and `AnchorTimeoutReasonV1`,
  `WorkerTimeoutLedgerState`, `EventAnchorWorkerTimeout`,
  `EventAnchorLateSubmitted`, `EventAnchorLateExpired`,
  `EventWorkerDispatchPaused`, `EventWorkerDispatchResumed`.
- Add `ServiceBondState.dispatch_paused` (14) and `pause_reasons` (15).

Batch settlement and quota

- Add `WorkerBatchState`, `WorkerBatchTaskState`, `WorkerBatchStatusV1`,
  queries `WorkerBatch`, `WorkerBatches`, `WorkerBatchTasks`, events
  `EventWorkerBatchQueued`, `EventWorkerBatchSettled`,
  `EventWorkerBatchForfeited`.
- Add `hub.v1.WorkerQuotaState` and the Hub query `WorkerQuota`.
- Add `ServiceParamsV1` fields 23-28: `worker_bond_floor_revenue_periods`,
  `worker_quota_period_value_bps_of_bond`, `stop_dispatch_on_unbond_request`,
  `unbond_requires_no_open_tasks`, `min_validator_separation`,
  `worker_bond_floor_by_tier` (`WorkerBondFloorV1`).

Verifier accounting, brake

- Add `MsgDeclareModelSupport.audit_capability` (6) and
  `ModelCapabilityState.audit_capability` (7): a Verifier that audits anchor
  proofs needs neither a GPU nor `verification_capability`.
- Add `ServiceBondState.bond_funder_addresses` (13).
- Add `VerifierAuditStandingState`, `AnchorBrakeState`,
  `MsgReleaseAnchorBrake`, `EventAnchorBrakeTripped`,
  `EventAnchorBrakeReleased`.
- Add `FaultKind` values ANCHOR_VERIFIER_MISSED (10) and
  ANCHOR_VERIFIER_WRONG_VOTE (11).
- Add `ServiceEndpointKind.SERVICE_ENDPOINT_KIND_ANCHOR_RELAY` (5).

Registration hash and input token count

- Add `InferEvidenceRequirementV1.registration_hash` (4), optional and only for
  WORKER_ANCHOR_OPENING. An entry that leaves it empty is encoded and hashed
  exactly as before.
- Add `OrderInputTokensAttestationV1` under the new domain
  `TRUEOPEN_ORDER_INPUT_TOKENS_V1` (vector
  `testdata/v1/task/order_input_tokens_v1.json`). `TaskOrderV3` is a closed
  signed field list and is not changed: the count is bound to the order by its
  digest and travels beside it, in `nexus.v1.OpenTaskHeader`
  `input_tokens_attestation` (13) and `MsgRecordDispatch`
  `input_tokens_attestations` (3). Publish the corresponding EIP-712 signature
  vector and negative cases in `task/order_input_tokens_eip712_v1.json`.

Parameters

- Add `VerificationParamsV1` fields 18-41 (panel size and threshold, vote,
  publication and late windows, timeout rolling count, Verifier bond multiple
  and allowance window, brake, batch settlement period and queue width, the
  logprob-mode slashes, `input_token_tolerance`). Fields 14-17 stay with the
  content-track contract.
- Panel closure derives the quorum from drawn members. Legacy audit standing
  and re-audit reward parameter fields are deprecated. They remain in the
  parameter commitment and do not select the panel fault or recovery rules.
- Task genesis fields 99-103 and Hub genesis field 110 carry the new tables.
  Task genesis 97-98 stay with the content-track contract.
- This changes the `TRUEOPEN_TASK_PARAMS_V1` and `TRUEOPEN_HUB_PARAMS_V2`
  commitments: both frame every field, a zero included. The `task_params_v1`
  and `hub_params_v2` vectors of `shared/params_v1.json` are regenerated.

### Anchor commitment audit: material the Worker does not keep retrievable

Additive on top of v0.6.1.

- Add AnchorVerdictV1.ANCHOR_VERDICT_V1_UNAVAILABLE = 4, a validator vote
  value only: the validator could not obtain the opening, proof or manifest the
  Worker recorded. It is accepted only in the second half of the verdict
  window, is tallied in the new AnchorVoteTallyV1.unavailable_power (field 6),
  never closes an audit early, and may be replaced by the same validator with
  PASS or REJECT while the vote window is open.
- Add AnchorResultSourceV1.ANCHOR_RESULT_SOURCE_V1_MATERIAL_UNAVAILABLE = 6: at
  the verdict deadline neither PASS nor REJECT had decided, PASS held at most
  1/3 and REJECT together with UNAVAILABLE held >= 2/3 of the bonded voting
  power. The audit is final REJECT and is settled as the existing timeout
  fault. Value 5 is left to the content-track contract.
- Add ServiceEndpointKind.SERVICE_ENDPOINT_KIND_ANCHOR_DA = 4: the
  data-availability store a Worker serves its audit material from, published
  in its service descriptor.
- Add AnchorAuditState.da_uri_prefix (field 60): the Worker's ANCHOR_DA
  endpoint at sampling. When set, every location recorded for the audit starts
  with it. Fields 35-59 are left to the content-track contract.
- Add EventAnchorVerdictFinalized.unavailable_power (field 8).
- AnchorAuditState.opening_uri and the other recorded locations are http:// or
  https:// URLs; the comment no longer mentions file://.

Silent validators still end an audit NO_VERDICT, which pays the task and slashes
nobody.

## v0.6.1

### Anchor commitment audit (ADR-0040), compute track

Additive on top of v0.6.0 (Phase 1). The devnet-only pre-release tags
`v0.6.0-anchor.1` and `v0.6.1-anchor.2` were cut from the Phase 0 line and are
superseded by this entry; no retained-data network consumed them.

- Add evidence kind 5, WORKER_ANCHOR_OPENING: an optional third Worker
  commitment, required only by Profiles that list it in
  required_infer_evidence. Receipts of Profiles without it are unchanged.
- Add task/v1/anchor.proto: AnchorAuditState, AnchorValidatorVoteState,
  AnchorVoteKeyState; MsgSubmitAnchorOpening, MsgSubmitAnchorProof (Worker
  service signer only), MsgSubmitAnchorValidatorVote (bonded validator operator
  or its registered vote address; final at >= 2/3 of the last total power),
  MsgRegisterAnchorVoteKey, the advisory MsgSubmitAnchorAuditResult; queries
  AnchorAudit, AnchorVotes, AnchorAuditsPending, AnchorVoteKey; event
  EventAnchorVerdictFinalized.
- Add DeadlineKindV1.ANCHOR_VERDICT = 18: a PASS round's settlement is held
  until the anchor verdict is final or its deadline passes. Values 14-17
  belong to the Phase 1 dispatch contract.
- Add task GenesisState fields 94-96 (anchor audits, votes, vote keys). Fields
  74-80 and 90-93 belong to the Phase 1 dispatch contract.
- Add VerificationParamsV1 fields 7-13: anchor_reject_slash_bps,
  anchor_verdict_window_blocks, anchor_audit_min_rate_bps,
  anchor_audit_risk_margin_bps, anchor_open_window_blocks,
  anchor_proof_window_blocks, anchor_timeout_slash_bps. Zero is a value, not a
  default; the three windows must be positive.
- **Commitment change:** TRUEOPEN_TASK_PARAMS_V1 now frames all ten
  VerificationParamsV1 fields in field-number order, so every TaskParamsV1
  body hashes differently from v0.6.0. Consumers must retain the previous
  encoder for versions recorded before activation and must not recompute or
  overwrite old metadata. The `task_params_v1` vector of
  `testdata/v1/shared/params_v1.json` is regenerated accordingly (the
  `hub_params_v2` vector is unchanged).
- Register `TRUEOPEN_WORKER_ANCHOR_COMMITMENT_V1` in `registry/v1/domains.json`
  (H_FIELDS_V1 over schema_version, chain_id, task_id, accepted_task_hash,
  worker_operator_address, evidence_schema_hash, anchor_commit_hash,
  anchor_commit_size_bytes) and publish its vector,
  `testdata/v1/task/worker_anchor_commitment_v1.json`, so Nexus and Cortex
  assert one digest instead of values each pins itself.
- Add three `*_worker_anchor_opening` vectors to
  `testdata/v1/task/task_data_auth_v1.json`: the metadata body, the fetch body
  and the ranged fetch body of one Worker evidence reference with
  EVIDENCE_KIND_WORKER_ANCHOR_OPENING (5). Kind 5 is valid only for
  Worker-produced evidence objects.
- Deployment requires a coordinated upgrade and this order: chain, every
  Builder (nexus), every Cortex node, the anchor sidecars, and only then
  registration of a Profile requiring kind 5.

## v0.6.0

Phase 1 is a coordinated breaking release for a fresh genesis. Consumers must
pin this release and its descriptor digest before activation; retained Phase 0
state and old parameter commitments are not supported.

- Define display-only input token counts from an accepted receipt's Worker
  token evidence size and generated count. Publish checked Go derivation and
  conformance cases alongside the V1 token-ID vectors, including unavailable
  values and overflow boundaries. Preserve all chain schemas, signing bytes
  and accounting rules. See #54 and `docs/TOKEN_USAGE_V1.md`.

- Add `task.v1.Query/TaskFrozenParams` (`GET /TrueOpen/task/v1/task/{task_id}/params`)
  returning a Task's frozen `TaskParamsV1` and its version, so a client can
  price a challenge round with the `selected_verifier_count`,
  `challenge_verifier_count` and `challenge_open_bond` the chain will read for
  that Task. Neither current parameters nor `QuerySessionResponse.params` can
  stand in for them. A missing Task row (compacted or unknown) is NotFound, a
  live Task whose binding or body is missing is Internal, and current
  parameters are never substituted. The request/response messages are new and
  the rpc is additive; `QueryTaskParams*` stays the current-parameter query.
  See #52.

- Add `IngressAPI.SubmitModelSupportConfirmation` for fee-paid relay of Cortex
  support refreshes. Carry the existing Hub confirmation as protobuf binary,
  preserving its type, signing domain and on-chain messages. Define replay,
  bounded batching and chain-confirmed recovery without a wallet requirement.

- Expand the fresh-network order ceiling to 7200 blocks and publish shared
  record/claim/rebuttal/challenge/response limits of 600/7200/1800/7200/1800.
  Preserve complete proof and epoch-body retention without adding a wait to
  off-chain admission, first output or successful recording.

- Add the Session-frozen `max_order_lifetime_blocks` parameter (field 23),
  bounded to 1..7200 in V1. Couple BuilderSet notice
  and pool retention to that bound. Session queries return frozen parameters
  and their version, so clients do not infer old clocks from current policy.
  The new field changes TaskParamsV1 commitments; regenerate all consumers
  before the coordinated fresh genesis.
  Expiry strictly follows the earliest height; admission additionally requires
  enough lifetime for the Session's frozen recording span.
- Require gas caps for all five dispatch challenge kinds and retain records
  through every hard response window. Automatic compensation exclusions expose
  a typed dismissal reason instead of asserting an unproven ACCEPTED attempt.
- Bind replicated rounds to `BuilderSyncRoundV1.bound_change_height` (field 10).
  Include it in canonical sync item and batch signatures so a same-epoch return
  to the same Builder cannot merge old and new round 0. Receivers key rounds by
  Task, binding height, epoch and round, and check the associated tickets.
- Require the original ticket/claim binding height when checking retained
  record proofs, alongside the original order height. A signed record cannot
  lower that frozen context or replace a missing one to bypass a key cutoff.
- Key compensation by Session/sequence, retain the paid marker through claim
  pruning, and freeze binding/epoch/round acceptor identities through Genesis.
  Define closed-Session admission, bounded tail cleanup and independent paid
  receipts after compaction. Rebuttal submitters use the current BuilderSet;
  recorded-task challenge authorization keeps its frozen Task Builders scope.
- Add explicit service-key revoke heights. Dispatch proofs compare the maximum
  of original order and ticket binding heights with previous/revoked cutoffs;
  handraise roots use their own root height. Preserve both claim heights and
  publish cutoff, binding-reset and cleanup acceptance cases.
- Add the pending-Builder error detail with its rotation activation height;
  stop all new orders while preserving dispatched work and its fresh roots.
- Clarify that service-key rotation events carry the newly current key's nonce
  and revocation events carry the revoked key's nonce. When a NOT_READY retry
  height exceeds the signed order's expiry, rebuild and re-sign the same
  unconsumed sequence with a later expiry and fresh preflight context.
- Freeze `earliest_submit_height` in `DispatchCompensationClaimState` (field 17)
  so previous-key record and reject rebuttals work for unrecorded orders. Keep
  the original claim height through Query, Genesis, replay and resolution; do
  not borrow another ticket's accepted record under the same TaskID.
- Add a signed `service_authorization_nonce` to `nexus.v1.DispatchResultHeaderV1`
  (field 6), `DispatchInputResponseV1` (field 9), `DispatchRevokeV1` (field 6) and
  `RecordResultNoticeV1` (field 6). These retained messages keep their original
  signed bytes across reconnect and service key cutover and verify against the
  current or previous key selected by that nonce, never older than their
  ticket's nonce, through `VerifyDispatchProof` (result header) or the new
  `dispatch.VerifyTicketBoundDispatchProof`. Stream bindings, requests and Builder
  sync transport stay current-key only; the new `dispatch.VerifyDispatchStreamBinding`
  requires the current ACTIVE key. A Builder closes an established stream when the
  Cortex binding key is revoked or rotated out; a Cortex closes it when the
  Builder's current key is revoked, but not at a Builder rotation activation.
- Define Builder sync duplicate items by byte-equal canonical item projections,
  exported as `dispatch.BuilderSyncItemCanonicalBytes`, and accept Sync requests
  as binary protobuf only.
- Complete TaskEventDetailV1: TAKEOVER_VOIDED destinations for a takeover voided
  by another registered takeover or a session bound elsewhere; RECORD_REJECTED
  without a ticket when none exists, RECORD_LATE for a missed record deadline and
  CONFLICT for unconsumed cascaded sequences.
- Add `compensated_amount` (field 8) to `task.v1.EventBuilderDispatchFaultRecorded`.
- Add `DISPATCH_REJECT_CODE_V1_SEQUENCE_NOT_NEXT` (38) for an unconsumed order ahead
  of the next expected sequence; SEQUENCE_CONSUMED now means the sequence is retired.
- Add a typed dispatch-readiness retry height and bounded recorded-replica recovery;
  specify saturated sticky age, inclusive order expiry and the two-block newer-root margin.
- Preserve frozen Task/Session parameter versions in Genesis, including historical
  bodies and non-current bindings, with derived reference counts and bounded
  retirement after the epoch policy lookup window.
- Publish exact preimages for the active data-unavailable Builder evidence variant
  and Worker dispatch draw, linked to their production digest functions.
- Register pagination selectors and cross-chain/cross-RPC vectors for the two
  Builder dispatch recovery queries and bounded value-evidence query. Check
  every paginated Query against its descriptor, registry and both vector domains.
- Freeze typed Builder-to-Builder replication in `nexus.v1`, with receiver-scoped
  canonical batch signatures, explicit oneof tags, current-key transport checks
  and independently computed signing/reserialization vectors.
- Define zero-based input chunks with consistent whole-input examples, complete
  Nexus lifecycle event codes and recovery details, and separate simultaneous
  keepalive probes by originating role.
- Complete omission proof inputs with the signed bound-root preimage when a
  newer root is used. Freeze first-upheld challenge identity for dispatch faults
  and compensation-first accounting before the independent Treasury penalty.
- Freeze the governable Worker stake/performance coefficients once per activated
  epoch snapshot header. Historical member queries, challenges and Genesis use
  the saved policy rather than current Task parameters.
- Add height-pinned Builder queries for open dispatch challenges and compensation
  claims, and freeze the event targets needed to discover and defend them.
- Define the verified epoch-start beacon source and epoch-zero dispatch boundary,
  snapshot eligibility projections, stream nonce/cursor/keepalive semantics and
  dispatch batch result identities. Publish linked derivation and result vectors.
- Register VerifierHandraiseV1 in the shared signing implementation, add its real
  signature vector, and expose pending service rotation as an admission-leaf reason.
  Remove the retired pool_hash fixture field and clarify VRF audit-query scope.

- Generate gogo equality for dispatch parameters and their nested policy entries,
  so the existing TaskParamsV1 equality method compiles in Go consumers.
- Bind Chunk/Fin signatures to dispatch_ticket_hash and rebuild Worker evidence
  from the accepted receipt's attempt. An old generation of the same order
  cannot falsely prove equivocation by an honest Worker.
- Fix service-key activation at E+2, retain one previous proof generation and
  gate another registration by its hard-limit interval and evidence duties.
  Restore signed Builder nonces and frozen record anchors; previous dispatch
  material is limited to orders before retirement. Remove old cutoffs, material
  counters, activation postponement, next-nonce duties and chain pending rejection.
- Complete value-evidence closure (deadline kind 14 and actual closed height),
  Worker contradiction slash configuration, and per-entry rejection categories.
  Bind roster authentication to chain/Builder and input access to the accept digest.
  Keep sticky_applied solely on the record; close revoke reasons to pre-accept RBF.
- Publish independently computed handraise roots/paths and verify raw64 output-header
  signatures over the ticket-bound digest. Fix header size and retired-attempt notes,
  cumulative token naming, delayed session comments and restrictive key-update vectors.
  Remove the unused extra dispatch-pool commitment.
- Add `cortex.v1.ChatCompletionOutputUsage.cached_prompt_tokens` (field 4,
  int32) for prefix-cache reads, mapped to `prompt_tokens_details.cached_tokens`.
  It is a reported subset of prompt_tokens and changes no on-chain accounting.
  This additive field does not change the withheld status of cortex.v1.
- Replace per-task Worker handraise admission and NATS/BusEnvelope with signed
  direct dispatch, immutable full-pool VRF order, sticky context and independently
  admitted dispatch/takeover entries. Reserve removed fields and event values.
- Add session prefunding, owner deposits, delayed withdrawal/CLOSE, delayed key
  restrictions/cancellation and two-step Builder takeover. Orders freeze funds
  only from the session ledger; settlement and refunds return to that ledger.
- Add compensation funding, rebuttable claims, winner-ineligibility facts,
  objective dispatch challenges, retained states, Genesis, queries and events.
  Freeze snapshot inputs for profile-specific historical weight reconstruction.
- Extend VRF registration to Builder identities; retain Validator beacon isolation.
  Add ticket-bound receipts/output/resume, typed streams and strict evidence
  verification. Activate bounded verifier value evidence; joint opening stays inactive.
- Reuse canonical signature/tree primitives through `dispatch`; retire `bus`.
- Revise preimages in place for fresh genesis: `TRUEOPEN_TASK_ORDER_V3` (27 fields),
  `TRUEOPEN_ORDER_OPENING_V2` (19 fields), `TRUEOPEN_INFER_RECEIPT_V3`,
  `TRUEOPEN_OUTPUT_STREAM_HEADER_V1`, `TRUEOPEN_SDK_BODY_SUBSCRIBE_OUTPUT_V1`,
  `TRUEOPEN_OUTPUT_CHUNK_V1`, `TRUEOPEN_OUTPUT_FIN_V1`,
  `TRUEOPEN_HANDRAISE_ROOT_V1`, `TRUEOPEN_DISPATCH_TICKET_V1`,
  `TRUEOPEN_DISPATCH_RECORD_V1`,
  `TRUEOPEN_BUILDER_EVIDENCE_CONTENT_V2`, `TRUEOPEN_WEIGHTED_DRAW_V1` (dispatch),
  `TRUEOPEN_HUB_PARAMS_V2`, `TRUEOPEN_TASK_PARAMS_V1` and
  `TRUEOPEN_TASK_TERMINAL_SUMMARY_V1`. No old decoder is retained.
- Consumers must pin one reviewed release and start a new genesis. See
  [contract and acceptance requirements](docs/PHASE1_CONTRACT.md). This candidate
  does not assign a release tag or claim Node/localnet acceptance.

## v0.5.1

### Registered session signing keys

- Add owner-authorized session key registration and SET/CLEAR updates, five
  StreamState fields, UpdateSessionKey RPC, and session_key_updated event 106.
- Add SessionParamsV1 field 11, max_session_key_blocks. Registration/renewal
  uses its current effective value; existing grants retain their expiry.
- Keep SignedOrderV2, task/order IDs, and EIP-712 order/request domains intact.
  First admission may recover to the registered key, subject to owner, expiry,
  signed anchor-height and cumulative max_fee checks. Zero spend_cap is unlimited.
  Already admitted tasks are not reauthorized against later grant changes.
- **Commitment change:** TRUEOPEN_TASK_PARAMS_V1 now includes the additional
  positive session parameter in field-number order. On retained-data networks,
  historical omitted/zero-limit parameter bodies retain their old preimage and
  commitment; consumers must retain that encoder for historical versions and
  pre-activation replay. Do not recompute or overwrite old metadata using the
  extended encoding. Coordinate the first new-rules height across validators.
  Existing order, request and SessionGrant preimages do not change.
- Freeze registration Amino/Web3 signing vectors for CreateSession, SET and
  boolean CLEAR, plus negative registered-request authorization ordering cases.
- Consumers must implement the new authorization semantics before enabling
  delegated orders. The additive descriptor does not make an old verifier accept
  a session-signed order. Deployment requires coordinated activation and
  parameter initialization. Consumers must pin the published wire release.

## v0.5.0

**Reviewed breaking change, pre-genesis.** The EIP-712 domain `chainId` is chosen by the signer and carried as `signature_chain_id`, and `Phase0ParamsV1.evm_chain_id` is removed (wire#42); the text form of Hash32 in REST and the Nexus ingress becomes `0x` followed by 64 lowercase hex (wire#44). Node, Nexus, Cortex and the SDK must upgrade together; no digest, Store or preimage bytes change.

### Text form of Hash32 carries a `0x` prefix (breaking for REST and Nexus ingress clients)

`REST_BYTES_ENCODING_HASH32_LOWER_HEX` and the string Hash32 fields of the Nexus
ingress now use one spelling: `0x` followed by exactly 64 lowercase hex
characters, 66 characters in all. Input accepts only that same form, so a bare
64-character hex string is rejected where it used to be required. The model
registration canonical JSON and the generation-parameter payloads already wrote
`0x`; this removes the mixed convention between them and the REST projection.

- `shared.v1.REST_BYTES_ENCODING_HASH32_LOWER_HEX`: output and input are
  `0x` plus 64 lowercase hex. `LOWER` constrains the hex letters only; the enum
  name and number are unchanged.
- OpenAPI projection: `pattern: ^0x[0-9a-f]{64}$`, `minLength: 66`,
  `maxLength: 66` (`tools/apply-rest-encoding`).
- `nexus.v1` `session_id` and `task_id` strings, and the ingress format step, take
  the `0x`-prefixed form; anything else is `NEXUS_INGRESS_MALFORMED` before
  projection.
- **Unchanged:** raw protobuf bytes, native gRPC, the Store and every hash or
  signature preimage; Base64 for variable-length bytes; bech32 account addresses
  (still no `0x`); canonical JSON payloads that are hashed (they keep their
  current spelling, so no digest changes); NATS subjects and the proposer VRF
  carrier; hex strings held in state; the hex in test vectors, which is a test
  file encoding. There is no descriptor change and no digest changes, and no stored data is
  affected; the REST shape and ingress fixtures are updated to the new spelling.
- Clients that read or build REST paths, query strings or JSON Hash32 values, and
  any Nexus or SDK caller that passes `session_id` or `task_id`, must move with
  the node release that adopts this.

### EIP-712 domain chainId chosen by the signer; `evm_chain_id` removed (breaking)

Ethereum wallets require the EIP-712 domain `chainId` to equal their active
network, so a domain pinned to a chain parameter forced users onto a TrueOpen
network that runs no EVM. The domain `chainId` of all four domains is now chosen
by the signer and carried next to the signature (TrueOpen/wire#42). This is a
pre-genesis break with no transition window: signers and verifiers of the old
and new rules do not interoperate, and node, Nexus, the SDK and Cortex must move
together. The proto change is declared in `release/reviewed-breaking.json` for
v0.5.0 against v0.4.0.

- **New carried fields**, each the domain `chainId` of its signature, in
  `1..MaxInt64` (0 is `NEXUS_INGRESS_MALFORMED` at the format step):
  `task.v1.SignedOrderV2.signature_chain_id = 4`,
  `nexus.v1.SessionGrantV1.signature_chain_id = 7`,
  `nexus.v1.TaskDataRequestAuthV1.signature_chain_id = 13` (USER only;
  CORTEX_SERVICE must carry 0) and
  `nexus.v1.SDKRequestEnvelopeV2.signature_chain_id = 14`. The transaction
  path keeps the upstream `ExtensionOptionsWeb3Tx.typed_data_chain_id`; only
  its rule changes, from "equals `evm_chain_id`" to `1..MaxInt64`.
- **`hub.v1.Phase0ParamsV1.evm_chain_id` is removed**; field 11 and the name
  are reserved. The `hub_params_v2` commitment in
  `testdata/v1/shared/params_v1.json` is recomputed without it (2265-byte
  preimage, 136 scalars); `task_params_v1` is unchanged.
- **Cross-chain isolation comes only from the `chain_id` string.** The
  verifier still takes `Tx.chain_id` and every typed `chainId` from its own
  chain; the domain `chainId` isolates nothing. Domain names, versions and
  typed structs are unchanged, so every existing digest computed with
  `424242` as the domain `chainId` is still the digest of the same message
  carrying `signature_chain_id = 424242`.
- **Identity, replay and retry bindings exclude signatures.** No identity,
  replay, dedup or OpenTask exact-retry binding may include the signature or
  `signature_chain_id`. An OpenTask retry under the same `idempotency_key`
  compares `task_hash`, `input_hash` and `input_size_bytes` only; a retry
  re-signed under another network is verified on its own and the stored
  `SignedOrderV2` is kept.
- **OpenTask may be signed by a session key.** OpenTask joins the
  session-allowed set; the grant user must also equal the `SignedOrderV2`
  user, otherwise `SDK_AUTH_SESSION_GRANT_INVALID`. The order itself is still
  signed by the wallet.
- `testdata/v1/shared/account_signing_v1.json`: every typed section, envelope
  and grant transport publishes its carried `signature_chain_id`, and
  `tools/verify-vector-consistency` requires it to equal the domain `chainId`
  the digest was built with. New sections and rows:
  `sdk_request_open_task_session` (session-signed OpenTask, accepted);
  `sdk_request_tampered_signature_chain_id` and
  `task_data_request_tampered_signature_chain_id` (renamed from the
  `other_evm_chain_id` rows); `sdk_request_signed_under_other_signature_chain_id`;
  wallet-network `signature_chain_id = 1` acceptances for the SDK request,
  Task data request, task order and session grant;
  `signature_chain_id_zero`, `signature_chain_id_above_max_int64`,
  `session_grant_signature_chain_id_zero`,
  `cortex_service_signature_chain_id_nonzero` and
  `open_task_session_grant_user_not_order_user` (rejections). The
  `open_task_with_session_grant` rejection is removed. On
  `msg_create_session_transaction`, `evm_chain_id` is renamed
  `typed_data_chain_id`.
- `bus` strict decoding pins `SignedOrderV2` field 4.
- **Wallet prompt surface.** Before this change an Ethereum wallet produced a
  TrueOpen typed-data signature only while on the network whose chainId was
  `evm_chain_id`; a site could still prompt a network switch, and Keplr never
  checked it, so this was a prompt rather than a guarantee. Now any site on any
  network can request one. What a user can check is the domain name
  (`TrueOpen Task Order`, `TrueOpen SDK Request`, `TrueOpen Task Data Request`,
  or `Cosmos Web3` for transactions) and the displayed content, including the
  `chainId` string. Wallet integrations should show the domain name and the
  `chainId` string prominently.
- **Consumers that reject unknown fields must regenerate first.** A decoder
  that rejects unknown fields (as Nexus does for `SignedOrderV2` at ingress)
  rejects field 4, 7, 13 or 14 until it is regenerated against this release,
  so every such consumer must upgrade before any client sends the new fields.

## v0.4.0

**Reviewed breaking change, pre-genesis.** User request signing moves to EIP-712 with session grants (see the breaking section below); Nexus and the SDK must upgrade together. Also includes the release-notes and SDK-coverage vectors merged after v0.3.3.

- `SubmitOrder`, `FetchOutputRef` and `RefreshCredential` are retired: once Nexus switches to
  `SDKRequestEnvelopeV2`, each always returns Unimplemented with
  `NEXUS_INGRESS_METHOD_RETIRED`, before parsing the request or verifying any
  signature. No body domain is defined for them. Comment-only change.
- User request verification rules are pinned; comment and fixture-note
  change only, with no field, domain, digest or signature changed:
  - The verifier rebuilds the `SDKRequest` and `TaskDataRequest` digests with
    its own `chain_id` and `evm_chain_id`, never the request's. A request
    signed for another chain fails at recovery with
    `SDK_AUTH_INVALID_SIGNATURE` (as `sdk_request_other_chain_id` shows), not
    at the format step. The replay key uses the verifier's own `chain_id`.
  - A wallet-signed USER `TaskDataRequestAuthV1` gets the same account check
    as `SDKRequestEnvelopeV2`: the recovered key must equal the account's
    stored `eth_secp256k1` key, otherwise `DATA_ACCESS_INVALID_SIGNATURE`.
    The service step then checks, in order, `builder_operator_address`
    (another Builder is `DATA_ACCESS_DENIED`), the
    `max_service_material_expiry_blocks` expiry window (`NEXUS_DATA_EXPIRED`,
    distinct from the retention `DATA_EXPIRED`), replay and the Task duty.
  - The envelope `chain_id` field (and the Task data request `chain_id`)
    must equal the verifier's own `chain_id`. A mismatch is rejected at the
    signature step with `SDK_AUTH_INVALID_SIGNATURE` or
    `DATA_ACCESS_INVALID_SIGNATURE`, never as `NEXUS_INGRESS_MALFORMED`. A
    session grant's `chain_id` is compared with the verifier's own `chain_id`.
  - OpenTask accepts only a chain-height expiry; a Unix millisecond value
    (10^12 or more) is `NEXUS_INGRESS_MALFORMED` at the format step. The
    height must satisfy
    `current_height <= expiry <= current_height + request_ttl_blocks`
    (Builder configuration, default 20), otherwise `SDK_AUTH_EXPIRED`; an
    unavailable chain height is a rejection.
  - `SDKRequestEnvelopeV2.signer_address` and the OpenTask `user_address`
    must be canonical lowercase Bech32 with the `trueopen` prefix, decoding
    to exactly 20 bytes, otherwise `NEXUS_INGRESS_MALFORMED` at the format
    step. The `TRUEOPEN_SDK_BODY_OPEN_TASK_V1` registry note says so.
  - `testdata/v1/shared/account_signing_v1.json` notes now state the timing
    the expected results assume: `max_session_grant_blocks` 400,
    `max_service_material_expiry_blocks` 604800 (any value of 800 or more
    gives the same results), `request_ttl_blocks` 20, current height 1200
    for the session rows, and 1000 for the OpenTask `sdk_request` row.

### User request signing: EIP-712 with session grants (breaking)

User requests to Builder Ingress and USER Task data requests are now signed as
EIP-712 typed data that a browser wallet can sign, a short-lived session key can
sign the read and delivery-progress requests after one wallet prompt, and every
request body digest is a registered `H_FIELDS_V1` domain. This is a
pre-genesis revision: digests and signatures computed under earlier releases
for the domains and messages named below are superseded, and every
implementation must move to this release. The proto change is a reviewed
break, declared in `release/reviewed-breaking.json` for v0.4.0 against
v0.3.3.

- **`SDKRequestEnvelopeV1` is renamed `SDKRequestEnvelopeV2`** (`nexus.v1`).
  Field numbers are unchanged. `request_domain` is now
  `TRUEOPEN_SDK_REQUEST_V2`; it is checked and used in the replay key but not
  signed. `signature` is now 65 bytes `R||S||V` (V in {27, 28}, low S) over
  the EIP-712 `SDKRequest` digest, and the verifier recovers the signer from
  it. `signer_pubkey` (field 12) is deprecated and ignored: no address is
  derived from or checked against it. The old signature - SHA-256 over the
  length-prefixed `TRUEOPEN_SDK_REQUEST_V1` field list, 64 bytes `r||s`, with
  a caller-supplied public key - is removed. The nine request messages that
  carry the envelope change type accordingly: `OpenTaskHeader`,
  `ConfirmOpenTaskRequest`, `SubscribeOutputRequest`, `AckOutputRequest`,
  `GetTaskEventsRequest`, `PrepareChallengeRequest`, and the deprecated
  `SubmitOrderRequest`, `FetchOutputRefRequest` and
  `RefreshCredentialRequest`.
- **New EIP-712 domain `"TrueOpen SDK Request"` version `"1"`** (chainId the
  EVM chain ID) with two primary types:
  `SDKRequest(string chainId,string method,string endpoint,bytes32 sessionId,bytes32 taskId,bytes32 requestNonce,uint64 expiryHeightOrTime,bytes32 bodyDigest,bytes32 sessionGrantHash)`
  and
  `SessionGrant(string chainId,string user,address sessionKey,uint64 expiryHeight,bytes32 grantNonce)`.
  `sessionGrantHash` is 32 zero bytes without a grant and
  `hashStruct(SessionGrant)` with one; the verifier derives it. `method` is
  the bare method name and `endpoint` the full procedure
  `/nexus.v1.IngressAPI/<Method>`, whose `<Method>` must equal `method`.
  `session_id` and `task_id` are decoded strictly from 64-character lowercase
  hex without `0x`; `request_nonce` is exactly 32 bytes; an expiry of 0 or
  below is rejected before projection; an OpenTask `task_id` must equal
  `TRUEOPEN_TASK_ID_V1(session_id, order_sequence)`. A SessionGrant is always
  signed under this domain, including when a Task data request carries it.
- **Session grant.** New message `SessionGrantV1` (`chain_id`, `user`,
  `session_key` raw 20 bytes, `expiry_height`, `grant_nonce` 32 bytes,
  `user_signature` 65 bytes) and the optional field
  `SDKRequestEnvelopeV2.session_grant` (13). A grant is valid while
  `current_height <= expiry_height <= current_height + max_session_grant_blocks`;
  there is no revocation. A session key may sign only SubscribeOutput,
  AckOutput, GetTaskEvents and PrepareChallenge, and GetTaskDataMetadata and
  FetchTaskData of an OUTPUT object. OpenTask and every other request must be
  signed by the wallet and are rejected with a grant. Grant failures have
  their own codes: `SDK_AUTH_SESSION_GRANT_INVALID`,
  `SDK_AUTH_SESSION_GRANT_EXPIRED` and `SDK_AUTH_SESSION_METHOD_NOT_ALLOWED`,
  and the `DATA_ACCESS_SESSION_*` counterparts on the Task data path. The
  verifier runs format, session method set, grant, request signature, then
  expiry and replay, stopping at the first failure; a wrong derived grant hash
  is a request signature failure (`SDK_AUTH_INVALID_SIGNATURE` or
  `DATA_ACCESS_INVALID_SIGNATURE`).
  `max_session_grant_blocks` is off-chain configuration that every Task
  Builder must set to the same value.
- **TaskDataRequest EIP-712 domain version `"2"`.** The USER path of
  `TaskDataRequestAuthV1` signs
  `TaskDataRequest(uint32 schemaVersion,string chainId,string builderOperatorAddress,string rpcMethod,bytes32 bodyDigest,uint32 requesterKind,string requesterAddress,uint64 serviceAuthorizationNonce,bytes32 requestNonce,uint64 expiryHeight,bytes32 sessionGrantHash)`
  under `"TrueOpen Task Data Request"` version `"2"`; version `"1"`, without
  `sessionGrantHash`, is no longer accepted. `TaskDataRequestAuthV1` gains
  field 12 `session_grant` (USER only). The CORTEX_SERVICE path and
  `TRUEOPEN_TASK_DATA_REQUEST_V1` are unchanged.
- **Five new body domains**, registered in `registry/v1/domains.json` as
  `H_FIELDS_V1` rows and replacing unregistered bare SHA-256 body digests:
  `TRUEOPEN_SDK_BODY_OPEN_TASK_V1`, `TRUEOPEN_SDK_BODY_SUBSCRIBE_OUTPUT_V1`,
  `TRUEOPEN_SDK_BODY_ACK_OUTPUT_V1`, `TRUEOPEN_SDK_BODY_GET_TASK_EVENTS_V1`
  and `TRUEOPEN_SDK_BODY_PREPARE_CHALLENGE_V1`. `tools/verify-registry` now
  requires all five.
- **OpenTask has no outer order signature.** `OpenTaskHeader.signature` and
  `signature_scheme` are deprecated, must be empty and do not enter the body
  digest. The order is authorized only by the SignedOrder EIP-712 user
  signature; the request envelope must be wallet-signed and recover to the
  order user, whose account must already hold its public key on chain. The
  OpenTask body takes `task_hash` recomputed from the order, never from the
  caller. `payload_ref` is not in the body: it must equal
  `"nexus://sha256/" || lowercase_hex(input_hash)`, a transport check only.
- **ConfirmOpenTask is not callable in V1.** Its body domain is not frozen, so
  the Builder returns FailedPrecondition with
  `NEXUS_INGRESS_CONTRACT_NOT_FROZEN`; it carries the V2 envelope type only
  so that the message stays defined.
- **Obsolete vector.** `account_signing_v1.json` `task_data_request` is now
  the version 2 vector. The version 1 vector is kept, unchanged, as
  `task_data_request_v1_obsolete` with `expect: reject`.
- **Vectors.** `account_signing_v1.json` gains `sdk_request` (OpenTask,
  wallet signed), `sdk_request_session` (SubscribeOutput, session-key signed),
  `session_grant`, `task_data_request_session` (GetTaskDataMetadata of an
  OUTPUT object under a grant), the `session_key` and `wrong_key` test keys,
  and `request_auth_negative_cases`: wrong chain ID and EVM chain ID, domain
  version 1, wrong signing key, `sessionGrantHash` mismatch in both
  directions, expired and out-of-window grants with the inclusive edges,
  a grant for another chain, OpenTask and UploadTaskResultObject with a
  grant, ConfirmOpenTask, a tampered body digest, zero and negative expiry,
  uppercase and `0x`-prefixed ids, a 16-byte nonce, a method/endpoint
  mismatch and an OpenTask `task_id` that is not derived from the order. New `testdata/v1/task/sdk_request_body_v1.json` has one base vector
  per body domain with tamper, replay and cross-domain rows.
- **Tools.** New `tools/internal/eip712`, a dependency-free Keccak-256,
  secp256k1 (RFC 6979, recovery) and EIP-712 implementation, checked against
  the Node-produced order signature. `tools/verify-vector-consistency` now
  recomputes every EIP-712 value (key derivations, domain separators, type
  hashes, hash_struct, signing digests, exact signatures, recovered
  addresses, the Tx vector from its canonical amino JSON, and every negative
  request row) and supports cross-domain replay rows.

Consumers that byte-compare fixture copies must refresh
`shared/account_signing_v1.json` and add `task/sdk_request_body_v1.json`.

### Vectors and notes

The items below add vectors and notes only: no preimage, framing or proto
field change. The proto edits they made are comments only.

- Generation parameter ranges. `DecodingParamsV1` comments now state the
  inclusive ranges the Keeper enforces: `temperature_milli` 0..2000,
  `top_p_ppm` 1..1000000, `top_k` 0..`generation.top_k_max` (default 1000),
  both penalties -2000..2000, `repetition_penalty_ppm` 100000..2000000. The
  chain fills no default. New `testdata/v1/task/generation_params_ranges_v1.json`
  has min, max, min-1 and max+1 for each field, with the accepted payloads and
  digests. The order projection does not bound `top_k`; only the generation
  parameter digest does.
- Order economics. The `TaskOrderV3` comment states how `order_value` is
  derived (`floor(max_output_tokens * price_bid / 1e6)` plus
  `floor(worker_max * verify_ratio_bps / 1e4)`, u64 with a 128-bit
  intermediate) and every rejection. New
  `testdata/v1/task/order_economics_v1.json` covers rounding and overflow.
- Fee denomination. The order EIP-712 `feeDenom`, `ProfileState.min_stake` and
  `registration_fee_paid`, and the projection's `min_stake` and
  `registration_fee` Coins are documented as the chain `business_denom`, with
  amounts only in state. `account_signing_v1.json` gains `fee_denom_source`
  notes.
- `account_signing_v1.json` gains `direct_sign_mode_transaction`: a
  SIGN_MODE_DIRECT transaction with an eth_secp256k1 key, from SignDoc bytes
  through keccak256 to the 64-byte signature, with the public key type URL.
- `task_order_v3.json`: every mutation row gains an `edit` that states its
  change machine-readably. Digests are unchanged.
  `tools/verify-vector-consistency` now recomputes every mutation row that has
  one.
- End-to-end vectors. New `testdata/v1/hub/model_registration_chain_v1.json`
  chains the golden manifest digest through the projection to the
  registration digest, and adds projection-only vectors with non-empty
  `ParserRefV1` values. New `testdata/v1/task/task_order_eip712_v1.json` links
  each accepted `task_order_v3.json` order to its EIP-712 signing digest.
- `manifest_uri_v1.json` gains IPv6 zero-run tie-break, IPv4-mapped and
  dotted-tail IPv6, label and port cases.
- New `testdata/v1/shared/rest_json_shapes_v1.json` shows how the Node REST
  gateway renders QueryTask (active and terminal), QueryProfile, QueryCortexNode
  and both Params responses: snake_case names, Hash32 as lowercase hex (omitted
  when unset), other bytes as Base64, 64-bit integers as strings.
- `testdata/README.md` and the fixture manifest notes list the three fixture
  values above 2^53 that are bare JSON numbers. The values are unchanged.

Consumers that byte-compare fixture copies must refresh
`hub/manifest_uri_v1.json`, `shared/account_signing_v1.json` and
`task/task_order_v3.json`.

- Release pages now carry only their own version's CHANGELOG section
  (`release/notes.sh`); the release job fails when the tag has no section.

## v0.3.3

**Fixture and notes correction only; no preimage, framing
or proto change.** Every base digest is unchanged. What changes is rows,
counts, names and notes that described the vectors wrongly, plus one added
vector and a CI check that would have caught the rest.

- `testdata/v1/shared/query_page_v1.json`: the `cross_chain` replay row of
  `query_selector_v1_hub_freeze_signals` still carried the digest of the
  preimage from before `model_id` became raw 32 bytes. Recomputed with the
  current framing: `163429a0…` → `efcd3bed…`. Every other tamper and replay row
  in the file recomputes to its published digest.
- `testdata/v1/shared/params_v1.json`: `hub_params_v2` `leaf_accounting` is
  corrected from 138 scalars / 34 submessages / 4 repeated to 137 / 32 / 4. The
  counting rule, which `task_params_v1` already followed, is now a file note:
  within the params frame, a non-frame field is a scalar, a frame whose first
  child is `element_count` is one repeated field (and that `element_count` is
  not a scalar), and any other frame below the root is a submessage. Node
  byte-compares this file, so its copy must be refreshed.
- `testdata/v1/shared/shared_domains_v1.json`: the `TRUEOPEN_BATCH_RESULT_V1`
  vector's `contract_section` now reads "Public wire domain
  TRUEOPEN_BATCH_RESULT_V1", matching `registry/v1/domains.json`.
- `source_commit` in `registry/v1/domains.json`, `registry/v1/framing.json` and
  `testdata/v1/manifest.json` is documented rather than changed. It names a
  commit of `source_repository` (TrueOpen/node), not of this repository, and
  pins only the registry rows without an `origin` and the `origin: node`
  fixtures. It is not reachable in the public history of that repository, so it
  is provenance only; tooling checks its form and that the two registries
  agree. `README.md` and the three JSON schemas now say so. No value was
  changed, because no public commit is the one those bytes were copied from.
- `registry/v1/domains.json`: the `TRUEOPEN_COMMIT_V1` note named
  `TRUEOPEN_RESULT_COMMITMENT_V1` as the source of `commit_hash`; the proto and
  the registry both define it as `TRUEOPEN_RESULT_COMMITMENT_V3`. The note is
  corrected.
- `testdata/v1/task/task_data_auth_v1.json`: the four `evidence_kind` mutation
  rows changed the kind by +1, which lands on a kind that is illegal for that
  object or request (a Verifier evidence object carrying
  `SETTLEMENT_ROOT_OPENING`, a result finalize selecting
  `VERIFIER_VALUE_OPENING`, an `OUTPUT` reference carrying
  `WORKER_VALUE_OPENING`). They were published as `digest_changes`; they are now
  `expect: reject_before_hash` rows with no digest and a `reason`, the reject
  convention `output_chunk_equivocation_v1.json` already uses. A file note
  explains the two row kinds.
- Canonical JSON notes: `canonical_json_v1.json` said Hash32 is written as 64
  lowercase hex, but the generation-parameter payloads write `model_id` as `0x`
  followed by 64 lowercase hex. The note now states the exception, and the
  `TRUEOPEN_TASK_GENERATION_PARAMS_V1` registry row gains a note saying the
  same. No vector bytes changed.
- Duplicate vector names are made unique by output position:
  `integrated_metric_leaf_position_{0,1,2}` in `result_metric_v3.json`,
  `verifier_topk_set_position_{0,1,2}` and
  `verifier_value_leaf_position_{0,1,2}` in `verifier_value_leaf_v1.json`, and
  `worker_value_leaf_position_{0,1,2}` in `worker_value_leaf_v1.json`. A
  consumer that selected these by the old name (or by name plus occurrence
  index) must switch to the new names or select by domain.
- `testdata/v1/task/result_receipt_v3.json`: new vector
  `metric_summary_v1_zero_leaves_optional_ratios_disabled`, a result with no
  metric leaves and both optional ratios (top-K Jaccard and union JS) disabled.
  Every count and number is 0, both optional ratios are absent, and the sample
  is judged PASS. It is computed by the same MetricSummaryV1 rule
  `verify-fixtures` applies to `metric_summary_v1_zero_leaves`, and that test
  now pins the comparison flags of each no-comparable-leaf vector.
- `tools/verify-vector-consistency` (new CI step in the `contract` job): it
  recomputes every `leaf_accounting` from its field tree, recomputes every base
  vector, tamper row and replay row from domain and fields and compares the
  result with the published digest, and requires vector names to be unique
  within a file. Run against the `v0.3.2` fixtures it reports exactly the stale
  replay digest, the wrong `leaf_accounting` and the duplicate names above.
- `testdata/v1/manifest.json`: sizes and SHA-256 refreshed for the nine changed
  fixtures.
- Removed references to non-public material from comments, notes and fixture
  prose; no semantic change.
- Release process (committed earlier on this branch): `release/README.md`,
  `CONTRIBUTING.md` and `VERSIONING.md` now require Node, Cortex and SDK to be
  verified against the candidate wire commit before the tag is cut, and a wire
  tag to exist before any consumer pin update merges.

## v0.3.2

**Fixture-only correction, digest-changing, pre-genesis.** No proto change.

- `testdata/v1/shared/params_v1.json`: `hub_params_v2` omitted
  `SupportParamsV1.max_model_support_deactivate_items_per_block` (field 14),
  which `v0.3.0` added to the proto, so `v0.3.0` and `v0.3.1` published a
  `TRUEOPEN_HUB_PARAMS_V2` digest computed over a message without that field.
  The field is added at its position with value 32; digest `62cc263e…` →
  `56c5d2e3…`, with the replay and tamper rows recomputed. Under the "Before
  genesis" policy in `VERSIONING.md`, the `hub_params_v2` digest published by
  `v0.3.0` and `v0.3.1` is superseded and implementations move to `v0.3.2`.
- `tools/verify-params-fixture` (new CI step): every field of every params
  message the parameter vectors encode must appear in the fixture, by name and
  in field-number order, so a params field added to the proto without a
  fixture entry fails CI.

## v0.3.1

**Digest-changing, pre-genesis.** The V3 model projection
gains a field in place, so `TRUEOPEN_MODEL_CHAIN_PROJECTION_V3` and
`TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3` digests change and an implementation
pinned to `v0.3.0` computes different values for the same registration. No chain
runs `v0.3.0`; implementations move to `v0.3.1` together. Proto changes are
additive, so `buf breaking` is clean.

Revised in place under the "Before genesis" policy in `VERSIONING.md`:
`TRUEOPEN_MODEL_CHAIN_PROJECTION_V3` and `TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3`
(through `chain_projection_hash`). Digests computed for these two domains under
`v0.3.0` are superseded; all implementations must use `v0.3.1`.

- `shared/v1/model_profile.proto`: `ModelProfileProjection.manifest_uri`
  (field 23), the registrant-hosted retrieval pointer for the manifest body.
  It enters the projection and registration digests; it is not inside the
  manifest and does not enter `manifest_hash`.
- `hub/v1/model_profile_state.proto`: `ProfileState.manifest_uri` (field 34),
  frozen with the profile version and returned by `Query/Profile`, which
  serves as the manifest-pointer query.
- `hub/v1/params.proto`: `ModelParamsV1.max_manifest_uri_bytes` (field 12,
  2048 in the published parameters).
- `testdata/v1/hub/manifest_uri_v1.json`: accepted and rejected `manifest_uri`
  forms for `https` and `ipfs`, with the strict reading taken where the syntax
  leaves room; `verify-fixtures` runs a reference validator over it.
- `testdata/v1/hub/model_profile_canonical_v3.json`: the projection carries a
  `manifest_uri` whose query contains `&`, written literally, so an encoder
  that HTML-escapes canonical JSON cannot reproduce it; `chain_projection_hash`
  `d9a3cc73…` → `e8bc8a61…`, registration digest `abd16723…` → `6a55016e…`.
- `verify-fixtures` re-encodes canonical JSON with HTML escaping off (it had
  used `json.Marshal`, which escapes `<`, `>` and `&`) and asserts the
  projection payload carries a literal `&`.
- `testdata/v1/shared/params_v1.json`: `hub_params_v2` includes the new cap;
  digest `b40396c3…` → `62cc263e…`, replay and tamper rows recomputed.
- `docs/MANIFEST_RETRIEVAL_V1.md`: fetch order, processing order, downloader
  safety obligations and the test scenarios implementers must cover.
- `release/reviewed-breaking.json` is retired: it authorized the `v0.3.0`
  break against `v0.3.0-rc.2`, and this release has no `buf breaking` findings.

- The release job picks the previous release as its compatibility baseline by
  semantic version, ordering a pre-release before its release; it had picked
  `v0.3.0-rc.2` over `v0.3.0`.

## v0.3.0

- `hub/v1/daily_support.proto`, `hub/v1/params.proto`, `hub/v1/genesis.proto`:
  add `ModelSupportDeactivateCursorState`, a bounded one-way sweep that
  deactivates every `ModelSupportState` row for a model after it transitions
  to FROZEN or DELISTED (`GenesisState` field 105), and its per-block budget
  `SupportParamsV1.max_model_support_deactivate_items_per_block` (field 14),
  independent from the existing recheck-cursor budget. Purely additive.
- `task/v1/infer_receipt.proto`: the byte-exact expansion of
  `TRUEOPEN_INFER_EVIDENCE_COMMITMENTS_V1` in the comment wrote the list
  elements at the top level and gave the domain as 35 bytes. It now matches
  the published vectors and the encoding every implementation uses: a leading
  `uint32_be(count)` plus one repeated field that carries its own count and the
  length-framed elements; the domain is 38 bytes. Comment only; no encoding or
  vector changes.
- `result_metric_v3.json`: publishes `metric_aggregate_proof_v1`, the v0.3.0
  aggregate proof (`PREFILL_METRIC_AGGREGATE_PROOF_V1`, 504 bytes) of the same
  Verifier result, with `model_id` framed as its raw 32 bytes, like every other
  v0.3.0 encoding of a model ID. Its digest replaces the opaque
  `aggregate_proof_hash` in `result_v3_signing_digest` and the V2 reveal
  payload and the `aggregate_proof` content hash in the Verifier evidence
  manifest (`evidence_bundle_manifest_v1`, still 603 bytes); the manifest's
  bundle hash, the result signing digest and the payload digest are
  recomputed. `verify-fixtures` rebuilds the proof from the published chain and
  checks every link.
- `canonical_json_v1.json`: the Verifier evidence manifest
  (`evidence_bundle_manifest_v1`) named the Worker as `producer_operator` and a
  placeholder `evidence_schema_hash`. It now belongs to the Verifier result it
  is bound to (the Verifier's address, the chain's evidence schema hash); its
  bundle hash, `result_v3_signing_digest` and the V2 reveal payload are
  recomputed, and `verify-fixtures` checks the manifest identity against the
  result.
- `result_receipt_v3.json`: `verify-fixtures` recomputes `metric_summary_v1`
  from the published metric leaves with an integer-only implementation of the
  MetricSummaryV1 rules (half-up mean, nearest-rank percentiles saturating at
  the uint32 maximum, rank-delta rate over comparable leaves, compared counts);
  the published summary already matched, so no digest changes.
- `result_receipt_v3.json`: two standalone summaries pin the case with no
  comparable leaf, every comparison enabled. `metric_summary_v1_zero_leaves`
  (no leaves, a legal zero-token output judged PASS with count 0): every
  numeric field 0, both ratios present(0), all counts 0.
  `metric_summary_v1_worker_values_missing` (three leaves whose Worker values
  are all missing): abs logprob diff mean/p95/p99 4294967295, rank-delta rate
  1000000, top-K Jaccard present(0), union JS present(1000000), compared counts
  0, so it never reads as agreement. When no comparable leaf exists, a
  Verifier-side miss produces no summary (a Verifier execution failure), so it
  has no vector; with comparable leaves, missing positions count in the summary.

## v0.3.0-rc.2

Second pre-release of v0.3.0. Fixture-only corrections to the v0.3.0 vectors,
plus the release job now marks pre-release tags as pre-releases. No proto,
registry or encoding rule changes; `buf breaking` against `v0.3.0-rc.1` is
clean, so the reviewed-breaking declaration that authorized the v0.3.0 break
against `v0.2.2` is retired.

- `result_receipt_v3.json`: `result_v3_signing_digest` and
  `verifier_result_payload_v2` now name the Verifier evidence manifest this
  release publishes (`canonical_json_v1.json`, 603 bytes, `5b56779a…`)
  instead of the retired 556-byte one. `verify-fixtures` now checks that
  link, so the two cannot drift apart again.
- `infer_receipt_v3.json`: adds `infer_receipt_v3_distinct_counts`, in which
  `generated_token_count` and `output_leaf_count` differ. With both at 3,
  an implementation that swapped the two fields reproduced every vector.
- `metric_leaf_v3.json`: adds `metric_leaf_v3_worker_rank_outside_top_k`, a
  finite leaf with `worker_rank` 0, so `effective_rank(0) = required_top_k
  + 1` is pinned; `verify-fixtures` checks `rank_delta` on every finite leaf.
- `output_stream_header_v1.json`: names the service key the header
  signature verifies under.
- Generation-parameter payloads (`canonical_json_v1.json`
  `task_generation_params_v1`, `generation_params_v1.json`) were produced with
  HTML escaping on (`\u003c/s\u003e`); canonical JSON writes `<`, `>` and `&`
  as themselves. Both are regenerated (new digests `b9cc1d8c…` and
  `632e73cf…`), and `verify-fixtures` rejects HTML escapes in these payloads.
  `docs/CANONICAL_ENCODING_V1.md` now states the string escaping rule and that
  signed integers are allowed where the schema declares them.
- The Worker A-level bundle carries `generation_params`, the exact canonical
  generation-parameter bytes, so a Verifier has the parameters it prefills
  under. `evidence_bundle_manifest_worker_token_v1` gains that artifact; the
  A-level `encoded_size_bytes` still counts only the two token-id artifacts.
- The vectors are now consistent end to end: the A-level commitment and both
  `infer_receipt_v3` vectors bind the real generation-parameter digest instead
  of a placeholder, with the commitment list, receipt digests and the V2
  reveal payload recomputed; the Worker evidence confirmations in
  `builder_confirmation_v1.json` name the published commitments, manifest
  lengths and artifact totals. `verify-fixtures` checks each link.
- The Verifier side binds the same parameters: every metric leaf in
  `metric_leaf_v3.json` and `result_metric_v3.json`, and
  `result_v3_signing_digest`, carry the real generation-parameter digest
  instead of a placeholder; the metric roots, the result signing digest and
  the V2 reveal payload are recomputed, and `verify-fixtures` checks the link.

## v0.3.0-rc.1

Pre-release of v0.3.0. Node, Nexus and Cortex implement against this
descriptor; `v0.3.0` final follows once those implementations and a localnet
run confirm it, and any break found first ships as a further `-rc`.

Breaking. This release freezes the contract a fresh genesis starts from.
Consumers must regenerate from it and start from fresh genesis state; no stored
state is migrated. The reviewed-breaking declaration is scoped to
`v0.3.0-rc.1` against `v0.2.2`.

### Model identity, source and parsers

- `model_id` is a Hash32 everywhere, derived as
  `H_FIELDS_V1("TRUEOPEN_MODEL_ID_V1", chain_id, provider, repo_id,
  proposer_address)`. The Keeper recomputes it on every registration, so a
  model is bound to its source and its registrant, and a different repository
  or owner is a different model. Every `model_id` field is `bytes` with Hash32
  REST encoding.
- `ModelState` gains `provider` and `repo_id`, written once when the model is
  created. `ProfileState` gains `source` (`ProfileSourceRefV1`),
  `tool_call_parser` and `reasoning_parser`.
- `ModelProfileProjection` gains `source` (`SourceRefV1`, field 20),
  `tool_call_parser` and `reasoning_parser` (`ParserRefV1`, fields 21 and 22).
  Registration moves to `TRUEOPEN_MODEL_CHAIN_PROJECTION_V3`,
  `TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3` and `TRUEOPEN_MODEL_MANIFEST_V4`.
- `HubParamsV2.model` (field 16, `ModelParamsV1`) holds the governed
  tool-call and reasoning parser allowlists and the byte caps for source and
  parser strings.
- The EIP-712 order domain moves to version `"3"`, and `TaskOrder.modelId` is
  `bytes32`: the Hash32 itself rather than the keccak of a string.

### Model-scoped support

- `ModelCapabilityState` and `ModelSupportState` are keyed by operator and
  model. Declaring support once covers the model's current and future profile
  versions, while task admission continues to bind the selected profile.
- Model state owns the active supporter count, active support stake, effective
  minimum stake, and pending minimum-stake transition. Profile state no longer
  carries support-derived aggregates, and `ProfileStatusSource` reserves the
  retired `AUTO_SUPPORT` value.
- Daily confirmations commit to a canonical model list under
  `TRUEOPEN_SUPPORT_MODELS_V1`, carrying each model ID as 32 raw bytes in
  strictly ascending order; the former profile-list domain is retired.
- Epoch summaries retain unique model identifiers in raw Hash32 byte order;
  profile versions and composite model/profile strings are invalid. A
  committed truncation flag distinguishes bounded omission from repetition,
  and the query exposes only the complete immutable receipt.
- A bounded recheck cursor and explicit suspension reasons make minimum-stake,
  jail, and bond transitions deterministic without scanning all support rows.
  `ServiceParamsV1.min_stake_grace_period_blocks` (field 22) sets the grace
  period for newly scheduled transitions.
- `ProfileCapabilityState`, `SupportDeactivateCursorState`, `ProfileKeyV1` and
  the `ProfileCapability` query are removed.

### Two-level Worker evidence and V3 receipts

- Worker evidence splits in two. `WORKER_TOKEN_OPENING` (4, new) commits to
  the input and generated token ids and `finish_reason` under
  `TRUEOPEN_WORKER_TOKEN_COMMITMENT_V1`. `WORKER_VALUE_OPENING` (1) commits to
  the Merkle root of the Worker's per-position values under
  `TRUEOPEN_WORKER_VALUE_COMMITMENT_V3`. Trace and checkpoint artifacts are
  gone.
- `InferReceiptV3` carries exactly those two commitments, sorted by enum value,
  under `TRUEOPEN_INFER_RECEIPT_V3`.
- A Verifier now commits to its own values: `TRUEOPEN_RESULT_COMMITMENT_V3`
  binds `verifier_value_root` and the salt instead of `result_payload_hash`,
  so the commit can be locked before the Worker's values are readable.
  `ResultReceiptV3` adds `verifier_value_root` and `metric_leaf_count`, is
  signed under `TRUEOPEN_RESULT_V3`, and reserves field 19. The payload digest
  remains the reveal's integrity check under
  `TRUEOPEN_VERIFIER_RESULT_PAYLOAD_V2`.
- Value leaf and root domains are added for both sides, together with
  `TRUEOPEN_PREFILL_VERIFIER_TOPK_V1`; the metric leaf and root move to V3.
- `InferReceiptState`, `ResultReceiptState`, `CommitState` and `TaskCoreState`
  store the new receipt and order fields. `EventResultAccepted` carries
  `verifier_value_root` in field 7, and field 6 (`result_payload_hash`) is
  reserved.
- `TaskDataObjectRefV1` gains `evidence_kind`, so the two Worker bundles of one
  round are distinct objects, and `FinalizeTaskResultRequest` finalizes each by
  kind. The five task-data body domains and
  `TRUEOPEN_BUILDER_STORAGE_CONFIRMATION` move to `_V2`.
- `MsgSubmitVerifierValueEvidence` and `VerifierValueEvidenceKindV1` are
  registered ahead of activation, and `MsgReportDataUnavailable` gains
  `evidence_kind` and `reason`.
- `cortex.v1` (still withheld) follows the split. `InferResponse` returns
  `token_ids_ref` and `position_values_ref`, naming a `TokenIDsV1` and a
  `PositionValuesV1` artifact, in place of `trace_ref` and `checkpoint_ref`;
  `ManagedModelCapability` advertises the matching `supports_*` flags. Verify
  takes token ids only and returns the verifier's own `verifier_values`; the
  comparison against the Worker moves into Cortex, so `MetricSampleV1`,
  `MetricOptionalFP` and `VerifyResponse.metric_samples` are removed. Values
  cross this hop as doubles and are converted to `fp_1e6` in Cortex alone.

### Reserved encryption slots

- `TaskOrderV3` (28 fields) replaces `TaskOrderV2`: `payload_mode`
  (`PayloadModeV1`), `input_key_commitment` and `user_recipient_pubkey` enter
  the task hash under `TRUEOPEN_TASK_ORDER_V3`.
- Both handraises gain `recipient_pubkey`; `InferReceiptV3` fields 15 to 18 and
  `ResultReceiptV3` field 18 hold key commitments.
- `OutputStreamHeaderV2` adds the attempt, stream instance and key fields and
  is Worker-signed under `TRUEOPEN_OUTPUT_STREAM_HEADER_V1`.
- `encryption_activation_height` is 0, so `PLAINTEXT` is the only accepted
  mode and every reserved slot must be empty.

### Representation and parameters

- Stored service-key responsibilities now carry raw Hash32 session and task
  identifiers, slash receipts use the protocol's uint32 effect index, and
  Builder parameters publish a 128-byte Builder-set ID bound.
- Builder-set mode is now a closed enum, and all Task reference counters use
  the common uint32 representation.
- `min_output_stream_frame_bytes` is 256.

Query, event, genesis, parameter, registry, and cross-language fixture surfaces
move together, so consumers cannot mix the old and new semantics.

## v0.2.2

Additive. Two enum values, one field and two vector entries arrive; no existing
field number, message name or digest changes.

- The Worker-signed Fin becomes the authoritative source of
  `finish_reason`. Three things follow from that, and they ship together
  because any one of them alone leaves the contract inconsistent.

  `task.v1.FinishReasonV1` gains `USER_STOP = 5` and `STOP_TOKEN = 6`.

  `USER_STOP` is what makes a user-stopped task a successful termination
  rather than an abandonment: the Worker signs a Fin carrying it and then
  signs the receipt, so a stopped task is indistinguishable in shape from any
  other completed one, and "no Fin" stays reserved for a Worker that failed or
  gave up, which produces no receipt either. Unlike every other value it
  cannot be checked -- the stop signal arrives off chain -- so it is accepted
  as a Worker assertion, as `MAX_OUTPUT_DURATION` already is.

  `STOP_TOKEN` is separate from `STOP_SEQUENCE` because an order may carry
  both stop strings and stop token ids, and which of the two ended the
  generation is a different fact. It is checkable: the last token of T belongs
  to the order's `stop_token_ids`.

- `nexus.v1.TaskDataObjectMetadataV1` gains `optional OutputFinV1 fin = 7`.

  `finish_reason` previously existed only on the subscription's terminal
  frame, so a non-streaming fetch returned text with no way to tell "the model
  finished" from "the budget cut it off". Whether a fact was obtainable
  depended on which retrieval path the caller chose, and retrieval is meant to
  be a transport detail. The field carries the Worker's original signed frame,
  byte-identical to the one the Builder replays, so the caller verifies it
  against the Worker's service key and compares `output_mmr_root` with the
  receipt rather than trusting the Builder.

  Present only for `OUTPUT` objects that have reached `STORED`. This release
  makes the field exist; populating it on `GetTaskDataMetadata(OUTPUT)` is
  Nexus's side of the change.

- `registry/v1/domains.json` corrects the `TRUEOPEN_OUTPUT_FIN_V1` entry.

  `origin` no longer names this repository as the source, and two statements
  the new rule makes false are removed: that `finish_reason` does not enter
  `TaskDataObjectMetadataV1` -- the MMR half of that claim still holds and is
  kept -- and that cancellation produces no `OutputFinV1`. The closed set
  becomes 1..6.

- `testdata/v1/task/output_mmr_v1.json` opens to the two new values.

  Without this the release would have shipped a contradiction: the vectors
  listed `5` under `rejected_finish_reason_values` as "unknown enum values
  fail closed" while the enum now defines 5 as `USER_STOP`, so a consumer
  implementing against the vectors would have rejected a legal Fin. The
  unknown-value sentinel moves to `7`, the first value above the closed set.

  The two new digests are derived rather than authored. `H_FIELDS_V1` hashes
  its preimage with a plain SHA-256, and `finish_reason` is the trailing
  `uint32_be` of the published `eos_token_preimage_hex`; substituting that
  field reproduces all four existing digests exactly, which is what
  establishes the derivation before it is used for 5 and 6.

  Nothing in this repository reads `accepted_finish_reasons` or
  `rejected_finish_reason_values`, and `verify-fixtures` only recomputes
  objects carrying `preimage_hex`, so no gate could have caught the
  contradiction. The enum and its vectors have no automated consistency check
  between them.

Consumers extending the closed set should note that it is a closed set by
design: `registry/v1` requires unknown values to fail closed before digest
verification, so a consumer that validates `finish_reason` rejects 5 and 6
until it regenerates against this release. On Node that check decides
transaction validity, which makes widening it a coordinated upgrade rather
than a redeploy.

## v0.2.1

Additive. A new proto package arrives **withheld**, so the release makes no
compatibility promise about it and no existing package changes.

- `cortex.v1` moves here from `TrueOpen/cortex`: `ChatInferInput` (the request
  body an SDK constructs), `ChatCompletionOutput`, and the
  `ModelManagementService` Cortex/model-service boundary. `go_package` now
  points at `github.com/TrueOpen/wire/gen/cortex/v1`, matching every sibling.

  The reason to move it is that two repositories were reading one schema, and
  the second copy is the one that drifts. `ChatInferInput` in particular is
  constructed by the SDK and parsed by Cortex.

  It is **withheld, not released**. Its fields are not frozen: an open design decision
  still assigns Cortex further changes to
  `chat_input` — an `output_decoding` block, a `tool_calling` block, and
  `manifest_version` 3. Releasing it now would mean breaking it next. Move it to
  `released` once those fields have landed.

  Documentation comments were added to 47 messages, RPCs and the service to
  satisfy this repository's `COMMENTS` lint rule, which the originating
  repository did not enforce. No field number, name or type changed in the move.

## v0.2.0

Reviewed breaking change. One field gains explicit presence; no field number,
message name or wire encoding changes.

- `nexus.v1.SubscribeOutputRequest.resume_after_seq` becomes `optional`.

  Under proto3 implicit presence, `0` and "unset" are the same bytes, and
  `seq = 0` is a legal first chunk. So "nothing received yet" and "received
  chunk 0 and nothing more" collide, and a subscriber that reconnects right
  after verifying the first chunk necessarily receives it a second time. Only
  the value `0` is ambiguous; every `n > 0` resumes exactly.

  The distinction was already needed and already faked. Nexus holds the resume
  point as `*uint64` and folds `0` back to nil at the boundary, with a comment
  explaining why it has to. `OutputStreamProgressV1.last_seq`, in this same
  file, already carries explicit presence for exactly this meaning -- two
  identical semantics with two different shapes.

  On the wire this is additive: field number 4, type `uint64` and the encoding
  of every value are unchanged, and a client that omits the field still means
  "replay from the beginning". buf classifies it as `FIELD_SAME_CARDINALITY`
  because the generated API changes -- a pointer in Go, an optional in
  TypeScript -- so it ships as a reviewed break, declared in
  `release/reviewed-breaking.json` rather than by loosening the gate.

## v0.1.1

Fixture repair. No protobuf change: the descriptor image, every field number and
every message name are identical to v0.1.0.

- Recompute the fixture digests that were carried over from the pre-rename
  vectors. A domain literal is hashed into its own preimage, so renaming the
  domains moved every digest derived from them. The v0.1.0 vectors recomputed
  the digests that have a top-level entry but kept the ones nested inside a
  frame, which then propagated into every digest computed from them.
  - `shared/framing_v1.json`: 11 MERKLE_ROOT_V1 roots and the secp256k1
    signature vectors.
  - `shared/params_v1.json`, `shared/query_page_v1.json`: replay rows that
    repeated the base digest and therefore pinned nothing.
  - `hub/candidate_pool_v1.json`: a nested slot binding, and the member set,
    pool, snapshot id and membership binding derived from it.
  - `hub/model_profile_canonical_v2.json`, `task/generation_params_v1.json`,
    `task/output_chunk_equivocation_v1.json`, `task/result_receipt_v2.json`.
- Align the published query selector set with the protos: drop the vectors for
  `PendingEarnings` and `RewardEligibleTasks`, which no proto declares, and
  publish the missing pair for `TaskGasReimbursements`, which they do.
- Restore the producer bindings dropped from eight hub vectors and correct four
  task ones that named helpers no consumer has.
- Restore `limits.max_output_tokens` in the generation params fixture and
  reconcile the two spellings of the nested metric summary field.
- Drop the superseded term-based builder set vector.
- Extend `tools/verify-fixtures` so this class of defect cannot be published
  again: it now recomputes MERKLE_ROOT_V1 and MMR_ROOT_V1 roots, which publish
  leaves and a root but no preimage and so were never checked, and it rejects a
  tamper or replay row whose digest equals the base digest.

## v0.1.0

- Initial TrueOpen wire protocol release.
- Publish neutral protobuf packages for bus, hub, nexus, shared, and task contracts.
- Publish canonical registries and cross-language compatibility fixtures.
