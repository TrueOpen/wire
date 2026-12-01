package main

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// The fee rule 3 admission maxima are recomputed here with arbitrary-precision
// integers, apart from the implementation that produced the vectors.
func TestRevenueSplitAdmission(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "revenue_split_v1.json")
	maxU64 := new(big.Int).SetUint64(^uint64(0))
	mulDiv := func(a, b *big.Int, d int64) *big.Int {
		return new(big.Int).Div(new(big.Int).Mul(a, b), big.NewInt(d))
	}
	seenAccept, seenReject := false, false
	for _, raw := range doc["admission_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		in := row["inputs"].(map[string]any)
		tokens := bigAmount(t, name, in["max_output_tokens"])
		price := bigAmount(t, name, in["price_bid"])
		reserve := bigAmount(t, name, in["tx_fee_reserve"])
		maxFee := bigAmount(t, name, in["max_fee"])
		ratio := big.NewInt(numberInt(t, in["verify_ratio_bps"]))
		routing := big.NewInt(numberInt(t, in["routing_fee_bps"]))
		model := big.NewInt(numberInt(t, in["model_revenue_bps"]))
		if routing.Int64() > 10_000 || model.Int64() > 10_000 {
			t.Fatalf("%s: a rate above 10000 bps is not a valid TaskFeeParamsV1", name)
		}

		worker := mulDiv(tokens, price, 1_000_000)
		verify := mulDiv(worker, ratio, 10_000)
		routingMax := mulDiv(worker, routing, 10_000)
		modelMax := mulDiv(worker, model, 10_000)
		value := new(big.Int).Add(worker, verify)
		required := new(big.Int).Add(new(big.Int).Add(value, routingMax), new(big.Int).Add(modelMax, reserve))
		accept := value.Sign() > 0 && required.Cmp(maxU64) <= 0 && required.Cmp(maxFee) <= 0
		for _, step := range []*big.Int{worker, verify, value, routingMax, modelMax} {
			accept = accept && step.Cmp(maxU64) <= 0
		}
		if (row["expect"] == "accept") != accept {
			t.Fatalf("%s: published %v, recomputed accept=%v", name, row["expect"], accept)
		}
		if !accept {
			seenReject = true
			continue
		}
		seenAccept = true
		for key, want := range map[string]*big.Int{
			"worker_max": worker, "verify_max": verify, "order_value": value,
			"routing_fee_max": routingMax, "model_revenue_max": modelMax, "required_max_fee": required,
		} {
			if row[key] != want.String() {
				t.Fatalf("%s: %s is %v, recomputed %s", name, key, row[key], want)
			}
		}
	}
	if !seenAccept || !seenReject {
		t.Fatal("admission cases must include both an accepted and a refused order")
	}
}

// The settlement items are derived here from each case's plan, independently
// of the generator, and every plan that names a hashed vector must carry that
// vector's amounts and addresses.
func TestRevenueSplitSettlementItems(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "revenue_split_v1.json")
	settlement := loadIntegratedFixture(t, "task", "round_settlement_v1.json")
	names := map[string]bool{}
	for _, list := range []string{"admission_cases", "item_cases"} {
		for _, raw := range doc[list].([]any) {
			name := raw.(map[string]any)["name"].(string)
			if names[name] {
				t.Fatalf("case name %q is used twice", name)
			}
			names[name] = true
		}
	}
	rules := map[int64]bool{}
	for _, raw := range doc["item_cases"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		plan := row["plan"].(map[string]any)
		rule := numberInt(t, plan["fee_rule_version"])
		rules[rule] = true
		amount := func(key string) *big.Int { return bigAmount(t, name, plan[key]) }

		checkRevenueSplitPlan(t, name, rule, plan, amount)
		if ref, ok := row["plan_vector"].(string); ok {
			checkRevenueSplitPlanVector(t, name, ref, plan, settlement)
		}

		held := row["worker_net_held_for_batch"].(bool)
		worker := addressHex(t, name, row["worker_operator_address"])
		var want []string
		add := func(kind, beneficiary string, value *big.Int, held bool) {
			if value.Sign() > 0 {
				want = append(want, fmt.Sprintf("%s|%s|%s|%v", kind, beneficiary, value, held))
			}
		}
		share := new(big.Int).Sub(amount("worker_verify_share_gross"), amount("worker_verify_share_maintenance"))
		if rule == 3 {
			add("WORKER_INFERENCE", worker, new(big.Int).Sub(amount("worker_net"), share), held)
			add("WORKER_VERIFY_SHARE", worker, share, held)
		} else {
			add("WORKER_INFERENCE", worker, amount("worker_net"), held)
		}
		for _, payout := range plan["verifier_payouts"].([]any) {
			p := payout.(map[string]any)
			add("VERIFIER_FEE", addressHex(t, name, p["operator_address"]), bigAmount(t, name, p["net"]), false)
		}
		if rule == 3 {
			add("ROUTING_FEE", addressHex(t, name, plan["routing_fee_payee"]), amount("routing_fee"), false)
			add("MODEL_REVENUE", addressHex(t, name, plan["model_revenue_payee"]), amount("model_revenue"), false)
		}
		for _, gas := range plan["gas_reimbursements"].([]any) {
			g := gas.(map[string]any)
			add("GAS_REIMBURSEMENT", addressHex(t, name, g["fee_payer"]), bigAmount(t, name, g["reimbursed_amount"]), false)
		}
		add("NETWORK_FEE", "", new(big.Int).Sub(amount("maintenance_fee"), amount("unpaid_seat_total")), false)
		if rule == 3 {
			add("UNPAID_SEAT", "", amount("unpaid_seat_total"), false)
		}
		add("REFUND", addressHex(t, name, row["session_owner"]), amount("refund_amount"), false)

		var got []string
		total := new(big.Int)
		for _, raw := range row["items"].([]any) {
			item := raw.(map[string]any)
			kind := strings.TrimPrefix(item["kind"].(string), "SETTLEMENT_ITEM_KIND_V1_")
			value := bigAmount(t, name, item["amount"])
			total.Add(total, value)
			got = append(got, fmt.Sprintf("%s|%s|%s|%v", kind, addressHex(t, name, item["beneficiary"]), value, item["held_for_batch"]))
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Fatalf("%s: items\n%s\nrecomputed\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if total.Cmp(amount("original_reserved_amount")) != 0 {
			t.Fatalf("%s: items sum to %s, not original_reserved_amount", name, total)
		}
	}
	if !rules[2] || !rules[3] {
		t.Fatal("item cases must cover fee rules 2 and 3")
	}
}

// checkRevenueSplitPlan holds a case plan to the settlement formulas it
// illustrates, so a case cannot derive items from an impossible plan.
func checkRevenueSplitPlan(t *testing.T, name string, rule int64, plan map[string]any, amount func(string) *big.Int) {
	t.Helper()
	sumNet, sumMaintenance := new(big.Int), new(big.Int)
	for _, payout := range plan["verifier_payouts"].([]any) {
		p := payout.(map[string]any)
		gross, maintenance, net := bigAmount(t, name, p["gross"]), bigAmount(t, name, p["maintenance"]), bigAmount(t, name, p["net"])
		if new(big.Int).Sub(gross, maintenance).Cmp(net) != 0 {
			t.Fatalf("%s: a payout net is not gross - maintenance", name)
		}
		sumNet.Add(sumNet, net)
		sumMaintenance.Add(sumMaintenance, maintenance)
	}
	gas := new(big.Int)
	for _, item := range plan["gas_reimbursements"].([]any) {
		gas.Add(gas, bigAmount(t, name, item.(map[string]any)["reimbursed_amount"]))
	}
	if new(big.Int).Sub(amount("worker_gross"), amount("worker_maintenance")).Cmp(amount("worker_net")) != 0 {
		t.Fatalf("%s: worker_net is not worker_gross - worker_maintenance", name)
	}
	total := new(big.Int).Add(amount("worker_net"), sumNet)
	for _, key := range []string{"maintenance_fee", "routing_fee", "model_revenue", "refund_amount"} {
		total.Add(total, amount(key))
	}
	total.Add(total, gas)
	if total.Cmp(amount("original_reserved_amount")) != 0 {
		t.Fatalf("%s: the plan does not conserve original_reserved_amount", name)
	}
	if rule == 2 {
		for _, key := range []string{"worker_verify_share_gross", "worker_verify_share_maintenance", "unpaid_seat_total", "routing_fee", "model_revenue"} {
			if amount(key).Sign() != 0 {
				t.Fatalf("%s: %s must be zero under fee rule 2", name, key)
			}
		}
		if numberInt(t, plan["routing_fee_bps"]) != 0 || numberInt(t, plan["model_revenue_bps"]) != 0 ||
			plan["routing_fee_payee"] != nil || plan["model_revenue_payee"] != nil {
			t.Fatalf("%s: the rates and payees must be empty under fee rule 2", name)
		}
		return
	}
	if plan["routing_fee_payee"] == nil || plan["model_revenue_payee"] == nil {
		t.Fatalf("%s: both payees are required under fee rule 3", name)
	}
	maintenance := new(big.Int).Add(amount("worker_maintenance"), sumMaintenance)
	if maintenance.Add(maintenance, amount("unpaid_seat_total")).Cmp(amount("maintenance_fee")) != 0 {
		t.Fatalf("%s: maintenance_fee is not worker + payout maintenance + unpaid_seat_total", name)
	}
	base := new(big.Int).Sub(amount("worker_gross"), amount("worker_verify_share_gross"))
	for _, fee := range []struct{ bps, amount string }{{"routing_fee_bps", "routing_fee"}, {"model_revenue_bps", "model_revenue"}} {
		want := new(big.Int).Div(new(big.Int).Mul(base, big.NewInt(numberInt(t, plan[fee.bps]))), big.NewInt(10_000))
		if want.Cmp(amount(fee.amount)) != 0 {
			t.Fatalf("%s: %s is %s, the charge base gives %s", name, fee.amount, amount(fee.amount), want)
		}
	}
}

// checkRevenueSplitPlanVector requires a case plan to carry the amounts and
// addresses of the hashed plan vector it names.
func checkRevenueSplitPlanVector(t *testing.T, name, ref string, plan map[string]any, settlement map[string]any) {
	t.Helper()
	vectorName, ok := strings.CutPrefix(ref, "task/round_settlement_v1.json#")
	if !ok {
		t.Fatalf("%s: plan_vector %q is not a round_settlement_v1 vector", name, ref)
	}
	var fields []any
	for _, raw := range settlement["vectors"].([]any) {
		vector := raw.(map[string]any)
		if vector["name"] == vectorName {
			for _, field := range vector["fields"].([]any) {
				if f := field.(map[string]any); f["name"] == "settlement_plan" {
					fields = f["fields"].([]any)
				}
			}
		}
	}
	if fields == nil {
		t.Fatalf("%s: plan_vector %q not found", name, ref)
	}
	byName := map[string]map[string]any{}
	for _, field := range fields {
		f := field.(map[string]any)
		byName[f["name"].(string)] = f
	}
	frameAmount := func(f map[string]any) string {
		return f["fields"].([]any)[0].(map[string]any)["utf8"].(string)
	}
	if byName["fee_rule_version"]["value"].(fmt.Stringer).String() != fmt.Sprint(plan["fee_rule_version"]) {
		t.Fatalf("%s: fee_rule_version differs from %s", name, ref)
	}
	for _, key := range []string{"worker_gross", "worker_maintenance", "worker_net", "maintenance_fee", "refund_amount",
		"original_reserved_amount", "worker_verify_share_gross", "worker_verify_share_maintenance", "unpaid_seat_total",
		"routing_fee", "model_revenue"} {
		want := "0"
		if f, present := byName[key]; present {
			want = frameAmount(f)
		}
		if plan[key] != want {
			t.Fatalf("%s: %s is %v, %s carries %s", name, key, plan[key], ref, want)
		}
	}
	for _, key := range []string{"routing_fee_payee", "model_revenue_payee"} {
		want := ""
		if f, present := byName[key]; present {
			want = f["hex"].(string)
		}
		if got := addressHex(t, name, plan[key]); got != want {
			t.Fatalf("%s: %s is %q, %s carries %q", name, key, got, ref, want)
		}
	}
	elements := func(key string) []map[string]any {
		var out []map[string]any
		for _, element := range byName[key]["fields"].([]any)[1:] {
			out = append(out, element.(map[string]any))
		}
		return out
	}
	payouts := plan["verifier_payouts"].([]any)
	if len(payouts) != len(elements("verifier_payouts")) {
		t.Fatalf("%s: payout count differs from %s", name, ref)
	}
	for i, element := range elements("verifier_payouts") {
		inner := map[string]map[string]any{}
		for _, field := range element["fields"].([]any) {
			f := field.(map[string]any)
			inner[f["name"].(string)] = f
		}
		p := payouts[i].(map[string]any)
		if addressHex(t, name, p["operator_address"]) != inner["operator_address"]["hex"] || p["net"] != frameAmount(inner["net"]) {
			t.Fatalf("%s: payout %d differs from %s", name, i, ref)
		}
	}
	gas := plan["gas_reimbursements"].([]any)
	if len(gas) != len(elements("gas_reimbursements")) {
		t.Fatalf("%s: gas count differs from %s", name, ref)
	}
	for i, element := range elements("gas_reimbursements") {
		inner := map[string]map[string]any{}
		for _, field := range element["fields"].([]any) {
			f := field.(map[string]any)
			inner[f["name"].(string)] = f
		}
		g := gas[i].(map[string]any)
		if addressHex(t, name, g["fee_payer"]) != inner["fee_payer"]["hex"] || g["reimbursed_amount"] != frameAmount(inner["reimbursed_amount"]) {
			t.Fatalf("%s: gas item %d differs from %s", name, i, ref)
		}
	}
}

// bigAmount parses a canonical unsigned decimal string.
func bigAmount(t *testing.T, name string, raw any) *big.Int {
	t.Helper()
	text, ok := raw.(string)
	if !ok || text == "" || (len(text) > 1 && text[0] == '0') || strings.Trim(text, "0123456789") != "" {
		t.Fatalf("%s: %v is not a canonical decimal amount", name, raw)
	}
	value, _ := new(big.Int).SetString(text, 10)
	return value
}

// addressHex returns the hex of an address column, or "" for a null address.
// The manifest verifier already holds every bech32 column to its hex.
func addressHex(t *testing.T, name string, raw any) string {
	t.Helper()
	if raw == nil {
		return ""
	}
	column, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("%s: %v is not an address column", name, raw)
	}
	return column["hex"].(string)
}
