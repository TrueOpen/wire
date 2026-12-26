package main

import (
	"math/big"
	"testing"
)

// The fee rule 5 admission maxima are recomputed here with arbitrary-precision
// integers, apart from the implementation that produced the vectors.
func TestFeeRule5Economics(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "fee_rule_5_economics_v1.json")
	maxU64 := new(big.Int).SetUint64(^uint64(0))
	mulDiv := func(a, b *big.Int, d int64) *big.Int {
		return new(big.Int).Div(new(big.Int).Mul(a, b), big.NewInt(d))
	}
	seen := map[bool]bool{}
	for _, raw := range doc["cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		in := row["inputs"].(map[string]any)
		rate := big.NewInt(max(numberInt(t, in["fee_in_quota_bps"]), numberInt(t, in["fee_over_quota_bps"])))
		compute := mulDiv(bigAmount(t, name, in["max_output_tokens"]), bigAmount(t, name, in["price_bid"]), 1_000_000)
		verify := mulDiv(compute, big.NewInt(numberInt(t, in["verify_ratio_bps"])), 10_000)
		fee := mulDiv(compute, rate, 10_000)
		required := new(big.Int).Add(new(big.Int).Add(compute, fee), bigAmount(t, name, in["tx_fee_reserve"]))
		accept := compute.Sign() > 0 && required.Cmp(maxU64) <= 0 && required.Cmp(bigAmount(t, name, in["max_fee"])) <= 0
		if (row["expect"] == "accept") != accept {
			t.Fatalf("%s: published %v, recomputed accept=%v", name, row["expect"], accept)
		}
		seen[accept] = true
		if !accept {
			continue
		}
		for key, want := range map[string]*big.Int{
			"compute_max": compute, "verify_max": verify, "worker_max": new(big.Int).Sub(compute, verify),
			"order_value": compute, "protocol_fee_max": fee, "required_max_fee": required,
		} {
			if row[key] != want.String() {
				t.Fatalf("%s: %s is %v, recomputed %s", name, key, row[key], want)
			}
		}
	}
	if !seen[true] || !seen[false] {
		t.Fatal("cases must include both an accepted and a refused order")
	}
}

func TestModelRegistrationDepositAminoSigningVectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "hub", "model_registration_deposit_amino_v1.json")
	rows := doc["cases"].([]any)
	if len(rows) != 2 {
		t.Fatal("expected the refund and the delisting")
	}
	verifyAminoSigningRows(t, rows)
}
