# V1 logprob judge: Verifier summary and single-sample verdict

A V1 panel judges a text (and any logprob-judged) task from one
`MetricSummaryV1` per Verifier and the task's frozen
`VerificationThresholds`. This document fixes how a Verifier derives that
summary for a V1 panel and how the chain (`JudgeV1Sample`, logprob mode) turns
it into PASS, GRAY or HARD_REJECT. Vectors:
`testdata/v1/task/v1_logprob_judge_v1.json`.

The legacy round summary (`result_metric_v3.json`) and the legacy round judge
(`JudgeMetricSample`) are not changed by anything below.

## Why

On real models an honest output carries a few isolated positions where the
Worker's step-by-step decode and the Verifier's prefill disagree by several
nats (measured on Qwen3.5-9B/27B FP8: about 0.5% of positions beyond 5 nat,
up to 7% of one order's positions beyond 0.5 nat, in batched and unbatched
runs alike). With nearest-rank tails the p95 of fewer than 20 positions and the
p99 of at most 100 are their maximum, so a single such position hard-rejected
an honest order. Every metric therefore allows an *anomaly budget* `t(n)` of
the `n` compared positions before it can hard-reject.

## Anomaly budget t(n)

Constants: `P = 500` bps, `ALPHA = 1 / 10^10`, `F = 2000` bps, `BINOM_MAX_N = 255`.

```
t(0) = 0
t(n) = min(n, max(c_B(n) - 1, floor(n * F / 10000)))   for 1 <= n <= BINOM_MAX_N
t(n) = floor(n * F / 10000)                              for n > BINOM_MAX_N
```

`c_B(n)` is the least `c` in `[1, n+1]` for which the chain's exact integer
binomial tail test `BinomTailExceeds(n, P, c, 1, 10^10)` (node
`x/shared/types/v1_binom.go`) is false; the test is monotone in `c`, so a binary
search over `[1, n+1]` finds it. `t(n) = n` for `n <= 7`: an output of at most
7 compared positions is never hard-rejected.

`n` is `finite_count` (the compared positions in `F` below).

## V1 panel summary

Identical to `MetricSummaryV1` of `result_metric_v3.json` except:

- `mean_abs_logprob_diff_fp_1e6 = round_half_up(sum_F min(abs_diff, 1000000) / |F|)`:
  every position's abs diff is capped at 1 nat before the mean.
- `abs_logprob_diff_p95_fp_1e6`, `abs_logprob_diff_p99_fp_1e6`: the
  nearest-rank 95th / 99th percentile of `F`'s abs diffs after dropping the
  `t(|F|)` largest; `0` when none is left; saturating at the uint32 maximum.
- `union_js_p99_fp_1e6` (when compared): the same over `F`'s union JS values.

The cases without a finite position (no leaves; every Worker value missing)
are unchanged.

## Single-sample verdict (JudgeV1Sample, logprob mode)

Let `finite = finite_count`, `n_all = finite + missing_compared_count`,
`N = pass_min_finite_count`, `floored = 0 < n_all < N and finite > 0`.

**PASS side** (the I5 short-output floor): when `floored`, the order is judged
as if it had `N` positions: `pass_min_finite_count` becomes `n_all`,
`mean_abs_logprob_diff` and `rank_delta_nonzero_rate` are scaled by
`finite / N` (round half up), `topk_jaccard_mean` moves toward `1000000` by the
same share. PASS when every enabled pass threshold holds on these values.

**REJECT side** (the anomaly budget): with `t = t(finite)` and
`D = N` when `floored`, else `finite`,

```
mean_R  = floor(max(0, mean_abs_logprob_diff * finite - t * 1000000) / D)
rank_R  = floor(max(0, rank_delta_nonzero_rate * finite - t * 1000000) / D)
jacc_R  = 1000000 - floor(max(0, (1000000 - topk_jaccard_mean) * finite - t * 1000000) / D)
```

(each only when its metric is compared; Jaccard only when present and at most
1000000). The tails are the summary's. HARD_REJECT when any enabled reject
threshold is reached on these values. Without a finite position nothing is
discounted.

The verdict is HARD_REJECT if the reject side holds, else PASS if the pass
side holds, else GRAY. A MISMATCH billing check is a HARD_REJECT first, as
before.

## Registration requirement

The budget only bounds an honest hard reject if the reject lines are set so
that the honest count of positions beyond a line rarely exceeds `t(n)`.
Calibrate per model and environment class on honest data under production
batching: each tail reject line at least 5x the honest maximum of its trimmed
statistic, and at least the lowest line for which a beta-binomial fit of the
per-order counts beyond it bounds `Pr[count > t(n)]` by `1e-7` for every `n`
(the I7 analysis gives 0.4 nat for `abs_logprob_diff` and 0.08 for union JS on
Qwen3.5-9B-FP8).
