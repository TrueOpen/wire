# V1 logprob judge: Verifier summary and single-sample verdict

A V1 panel judges a text (and any logprob-judged) task from one
`MetricSummaryV1` per Verifier and the task's frozen
`VerificationThresholds`. This document fixes how a Verifier derives that
summary for a V1 panel and how the chain (`JudgeV1Sample`, logprob mode) turns
it into PASS, GRAY or HARD_REJECT. Vectors:
`testdata/v1/task/v1_logprob_judge_v1.json` (schema
`trueopen-wire-v1-logprob-judge-v2`).

## Two judgments, selected by the profile

The frozen profile's two selectors choose the judgment. They come in pairs;
a profile naming a mixed pair does not register.

| `judgment_function_version` | `metric_aggregate_proof_version` | Summary | Verdict |
|---|---|---|---|
| `PREFILL_GENERATED_TOKEN_METRICS_V1` | `PREFILL_METRIC_AGGREGATE_PROOF_V1` | `MetricSummaryV1` of `result_metric_v3.json` (SummaryV3) | [V1 judgment](#v1-judgment) |
| `PREFILL_GENERATED_TOKEN_METRICS_ANOMALY_BUDGET_V1` | `PREFILL_METRIC_AGGREGATE_PROOF_ANOMALY_BUDGET_V1` | [anomaly-budget summary](#anomaly-budget-summary) | [anomaly-budget judgment](#anomaly-budget-judgment) |

A profile naming the V1 pair is judged exactly as before the anomaly budget
existed; the vectors carry both (`summary_legacy` / `verdict_legacy` and
`summary` / `verdict`). The aggregate proof's first field is the
`metric_aggregate_proof_version`, so its bytes for the V1 pair are unchanged.
The anomaly-budget pair is judged by V1 panels only; a legacy verify round
refuses it. The legacy round judge (`JudgeMetricSample`) is unchanged.

## Why the anomaly budget

On real models an honest output carries a few isolated positions where the
Worker's step-by-step decode and the Verifier's prefill disagree by several
nats (measured on Qwen3.5-9B/27B FP8: about 0.5% of positions beyond 5 nat,
up to 7% of one order's positions beyond 0.5 nat, in batched and unbatched
runs alike). With nearest-rank tails the p95 of fewer than 20 positions and the
p99 of at most 100 are their maximum, so under the V1 judgment a single such
position hard-rejects an honest order. The anomaly-budget judgment allows a
budget `t(n)` of the `n` compared positions before anything can hard-reject.

## V1 judgment

Let `finite = finite_count`, `n_all = finite + missing_compared_count`,
`N = pass_min_finite_count`. When `0 < n_all < N` and `finite > 0` (the I5
short-output floor) the summary is judged as if it had `N` positions:
`pass_min_finite_count` becomes `n_all`, `mean_abs_logprob_diff` and
`rank_delta_nonzero_rate` are scaled by `finite / N` (round half up),
`topk_jaccard_mean` moves toward `1000000` by the same share. The floored
summary then goes to both the reject and the pass lines: HARD_REJECT if any
enabled reject line is reached, else PASS if every enabled pass line holds,
else GRAY. A zero-leaf summary (zero-token output) is a HARD_REJECT under this
judgment (its Jaccard mean is 0); see the anomaly-budget judgment for the fix.

## Anomaly budget t(n)

Constants: `P = 500` bps, `ALPHA = 1 / 10^10`, `F = 2000` bps, `BINOM_MAX_N = 255`,
`CAP = 1000000`.

```
t(n) = TABLE[n]          for 0 <= n <= 255
t(n) = floor(n / 5)      for n >= 256   (= floor(n * F / 10000))
```

`TABLE` (256 entries, published as `budget_table` in the vectors) is
`min(n, max(c_B(n) - 1, floor(n * F / 10000)))` with `TABLE[0] = 0`, where
`c_B(n)` is the least `c` in `[1, n+1]` for which the chain's exact integer
binomial tail test `BinomTailExceeds(n, P, c, 1, 10^10)` (node
`x/shared/types/v1_binom.go`) is false. Node and cortex carry the table as a
constant; each has a test that recomputes every entry with that search.

Some values: `t(n) = n` for `n <= 7`; `t(8) = 7`, `t(16) = 10`,
`t(32) = 14`, `t(64) = 19`, `t(128) = 27`, `t(256) = 51`, `t(512) = 102`.

`n` is `n_all = finite + missing`: a missing position (and a non-finite Worker
value, which counts as missing) uses the budget first. With
`t = t(n_all)` and `m = missing_compared_count`:

- `m > t`: the sample is **over budget**;
- otherwise the budget left for anomalous values is `b = t - m`.

## Anomaly-budget summary

Identical to `MetricSummaryV1` of `result_metric_v3.json` except:

- `mean_abs_logprob_diff_fp_1e6 = round_half_up(sum_F min(abs_diff, CAP) / |F|)`:
  every position's abs diff is capped at 1 nat before the mean.
- `abs_logprob_diff_p95_fp_1e6`, `abs_logprob_diff_p99_fp_1e6`: the
  nearest-rank 95th / 99th percentile of `F`'s abs diffs after dropping the
  `b` largest (nothing dropped when over budget); `0` when none is left;
  saturating at the uint32 maximum.
- `union_js_p99_fp_1e6` (when compared): the same over `F`'s union JS values.

The cases without a finite position (no leaves; every Worker value missing)
are unchanged.

**Verifier gap.** A position whose Worker value is finite and whose Verifier
value is missing or non-finite is the Verifier's own execution failure: the
Verifier commits no sample for the task (it would otherwise count against the
Worker's budget). Vectors: `compare_cases`.

**Range.** The chain refuses, at reveal and at a reference verdict, an
anomaly-budget summary with `finite > 0` and a mean above `CAP`, or one whose
budget covers every finite position (`not over budget and b >= finite`) with a
non-zero abs diff or union JS tail. Vectors: `range_cases`. This catches part
of the summaries aggregated the V1 way (uncapped, untrimmed); a Verifier that
predates the anomaly budget refuses the profile outright (unknown
`metric_aggregate_proof_version`).

## Anomaly-budget judgment

**Zero-token output** (`n_all = 0`): PASS. Nothing is compared and nothing is
billed; an honest zero-token output (a `max_output_duration` that ran out
before the first token) is legal.

**Over budget** (`m > t(n_all)`): HARD_REJECT.

**PASS side** (the I5 floor as in the V1 judgment): PASS when every enabled
pass threshold holds on the floored values.

**REJECT side**: with `D = N` when `0 < n_all < N` and `finite > 0`, else
`finite`,

```
mean_R  = floor(max(0, mean_abs_logprob_diff * finite - b * CAP) / D)
rank_R  = floor(max(0, rank_delta_nonzero_rate * finite - b * 1000000) / D)
jacc_R  = 1000000 - floor(max(0, (1000000 - topk_jaccard_mean) * finite - b * 1000000) / D)
```

(each only when its metric is compared; Jaccard only when present and at most
1000000). The tails are the summary's. HARD_REJECT when any enabled reject
threshold is reached on these values. Without a finite position nothing is
discounted (the Verifier's worst values reject).

The verdict is HARD_REJECT if the sample is over budget or the reject side
holds, else PASS if the pass side holds, else GRAY. A MISMATCH billing check is
a HARD_REJECT first, as before.

## Registration requirement

**Checked by the chain** (an anomaly-budget profile does not register
otherwise; vectors `registration_cases`): every averaged reject line of a
compared metric must be reachable after the discount, whose largest values are
`(1 - F) x CAP` for the mean and the rank-change rate and `F x 1000000` from
below for the Jaccard mean:

- `reject_mean_abs_logprob_diff_min < 800000`
- `reject_rank_delta_nonzero_rate_min < 800000`
- `reject_topk_jaccard_mean_max > 200000`

**Not checked by the chain** (calibration): the budget only bounds an honest
hard reject if the reject lines are set so that the honest count of positions
beyond a line rarely exceeds `t(n)`. Calibrate per model and environment class
on honest data under production batching, out of sample: each tail reject line
at least 5x the honest maximum of its trimmed statistic, and at least the
lowest line for which a beta-binomial fit of the per-order counts beyond it
bounds `Pr[count > t(n)]` by `1e-7` for every `n`. The I7 analysis (one model,
Qwen3.5-9B-FP8, one set of 100 prompts, about 100 independent orders) gives
0.4 nat for `abs_logprob_diff` and 0.08 for union JS; its averaged reject
lines fail the check above (vectors thresholds `i7_recommended`).

## Residuals (disclosed)

- An output of at most 7 compared positions is never hard-rejected unless all
  of its positions are missing.
- Up to `t(n)` positions of any value reach GRAY at most (`t(16) = 10`,
  `t(32) = 14`, `t(64) = 19`, `t(128) = 27`); with pass lines calibrated at the
  honest maximum, a partial substitution of the later part of an output often
  PASSes (vector `rec_tail_suffix_n128_within`).
- With the I7 recommended calibration only the trimmed tails and union JS can
  hard-reject; the panel's deviation check compares the averaged metrics, not
  the tails.
