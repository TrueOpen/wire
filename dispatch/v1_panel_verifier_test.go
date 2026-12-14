package dispatch

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/cosmos/btcutil/bech32"
)

type v1PanelVector struct {
	Name                    string   `json:"name"`
	ChainID                 string   `json:"chain_id"`
	TaskIDHex               string   `json:"task_id_hex"`
	VerifyRound             uint32   `json:"verify_round"`
	VerifierOperatorAddress string   `json:"verifier_operator_address"`
	MetricSummaryHashHex    string   `json:"metric_summary_hash_hex"`
	PrimaryMetrics          []uint32 `json:"primary_metrics"`
	IsolatedPositionBreach  bool     `json:"isolated_position_breach"`
	BillingCheckVerdict     uint32   `json:"billing_check_verdict"`
	VerifiedBillingUnits    uint64   `json:"verified_billing_units"`
	ValueRootHex            string   `json:"verifier_value_root_hex"`
}

func decodeHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		t.Fatalf("bad hash32 %q", s)
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}

// The node computes these vectors (x/task/types V1PanelValueRoot); the wire
// copy must agree byte for byte.
func TestV1PanelValueRootVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/v1/task/v1_panel_reveal_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []v1PanelVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 5 {
		t.Fatalf("%d vectors", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		root, err := V1PanelValueRoot(V1PanelResult{ChainID: v.ChainID, TaskID: decodeHex32(t, v.TaskIDHex), VerifyRound: v.VerifyRound,
			VerifierOperatorAddress: v.VerifierOperatorAddress, MetricSummaryHash: decodeHex32(t, v.MetricSummaryHashHex),
			PrimaryMetrics: v.PrimaryMetrics, IsolatedPositionBreach: v.IsolatedPositionBreach,
			BillingCheckVerdict: v.BillingCheckVerdict, VerifiedBillingUnits: v.VerifiedBillingUnits})
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if hex.EncodeToString(root[:]) != v.ValueRootHex {
			t.Fatalf("%s: value root %x, vector %s", v.Name, root, v.ValueRootHex)
		}
	}
	if _, err := V1PanelValueRoot(V1PanelResult{ChainID: "c", TaskID: [32]byte{1}, VerifierOperatorAddress: file.Vectors[0].VerifierOperatorAddress,
		PrimaryMetrics: make([]uint32, V1PanelMaxPrimaryMetrics+1)}); err == nil {
		t.Fatal("more than the slot limit must be refused")
	}
}

// The C3 vectors (testdata/v1/task/v1_panel_result_v1.json, field form).
func TestV1PanelValueRootMatchesTheC3Vectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/v1/task/v1_panel_result_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name   string `json:"name"`
			Fields []struct {
				Name  string `json:"name"`
				UTF8  string `json:"utf8"`
				Hex   string `json:"hex"`
				Value uint64 `json:"value"`
			} `json:"fields"`
			DigestHex string `json:"digest_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("no C3 vectors")
	}
	for _, v := range file.Vectors {
		var in V1PanelResult
		for _, f := range v.Fields {
			switch f.Name {
			case "chain_id":
				in.ChainID = f.UTF8
			case "task_id":
				in.TaskID = decodeHex32(t, f.Hex)
			case "verify_round":
				in.VerifyRound = uint32(f.Value)
			case "verifier_operator_address":
				rawAddr, _ := hex.DecodeString(f.Hex)
				conv, err := bech32.ConvertBits(rawAddr, 8, 5, true)
				if err != nil {
					t.Fatal(err)
				}
				if in.VerifierOperatorAddress, err = bech32.Encode("trueopen", conv); err != nil {
					t.Fatal(err)
				}
			case "metric_summary_hash":
				in.MetricSummaryHash = decodeHex32(t, f.Hex)
			case "primary_metrics":
				b, _ := hex.DecodeString(f.Hex)
				for i := 4; i+4 <= len(b); i += 4 {
					in.PrimaryMetrics = append(in.PrimaryMetrics, uint32(b[i])<<24|uint32(b[i+1])<<16|uint32(b[i+2])<<8|uint32(b[i+3]))
				}
			case "isolated_position_breach":
				in.IsolatedPositionBreach = f.Value == 1
			case "billing_check_verdict":
				in.BillingCheckVerdict = uint32(f.Value)
			case "verified_billing_units":
				in.VerifiedBillingUnits = f.Value
			}
		}
		root, err := V1PanelValueRoot(in)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if hex.EncodeToString(root[:]) != v.DigestHex {
			t.Fatalf("%s: %x, vector %s", v.Name, root, v.DigestHex)
		}
	}
}

func TestV1VerifierBillingVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/v1/task/v1_verifier_billing_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Billing []struct {
			Name             string `json:"name"`
			AnomalyClass     uint32 `json:"billing_anomaly_class"`
			OnChainDigestHex string `json:"on_chain_attested_digest_hex"`
			SelfConsistent   bool   `json:"material_self_consistent"`
			RecomputedHex    string `json:"recomputed_attested_digest_hex"`
			Verdict          uint32 `json:"verdict"`
			Error            bool   `json:"error"`
		} `json:"billing_check"`
		Inputs []struct {
			Miner    uint64 `json:"miner_reported_input_tokens"`
			Verifier uint64 `json:"verifier_input_tokens"`
			Within   bool   `json:"within"`
		} `json:"input_tokens"`
		Audio []struct {
			Miner   uint64 `json:"miner_duration_ms"`
			Scanned uint64 `json:"scanned_duration_ms"`
			Bps     uint32 `json:"tolerance_bps"`
			Within  bool   `json:"within"`
			Error   bool   `json:"error"`
		} `json:"audio_duration"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Billing) == 0 || len(file.Inputs) == 0 || len(file.Audio) == 0 {
		t.Fatal("empty vector sections")
	}
	for _, c := range file.Billing {
		chain, _ := hex.DecodeString(c.OnChainDigestHex)
		recomputed, _ := hex.DecodeString(c.RecomputedHex)
		got, err := EvaluateV1VerifierBillingCheck(c.AnomalyClass, chain, c.SelfConsistent, recomputed)
		if (err != nil) != c.Error || got != c.Verdict {
			t.Fatalf("%s: verdict %d err %v, vector %d error %v", c.Name, got, err, c.Verdict, c.Error)
		}
	}
	for _, c := range file.Inputs {
		if InputTokensWithinV1AuditTolerance(c.Miner, c.Verifier) != c.Within {
			t.Fatalf("input tokens %d vs %d", c.Miner, c.Verifier)
		}
	}
	for _, c := range file.Audio {
		ok, err := AudioDurationWithinHeaderTolerance(c.Miner, c.Scanned, c.Bps)
		if (err != nil) != c.Error || ok != c.Within {
			t.Fatalf("audio %d vs %d at %d bps: %v %v", c.Miner, c.Scanned, c.Bps, ok, err)
		}
	}
}

// The step position draw, against vectors computed independently (Python).
func TestV1StepSamplePositionsVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/v1/task/v1_step_sample_positions_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name string `json:"name"`
			Seed string `json:"step_seed_hex"`
			Task string `json:"task_id_hex"`
			P0   uint64 `json:"p0,string"`
			P1   uint64 `json:"p1,string"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 4 {
		t.Fatal("too few vectors")
	}
	for _, v := range file.Vectors {
		seed, _ := hex.DecodeString(v.Seed)
		got, err := V1StepSamplePositions(seed, decodeHex32(t, v.Task))
		if err != nil || got != [V1StepSamplePositionsCount]uint64{v.P0, v.P1} {
			t.Fatalf("%s: %v %v, vector %d %d", v.Name, got, err, v.P0, v.P1)
		}
	}
	if _, err := V1StepSamplePositions(make([]byte, 31), [32]byte{1}); err == nil {
		t.Fatal("a short seed must be refused")
	}
	if _, err := V1StepSamplePositions(make([]byte, 32), [32]byte{1}); err == nil {
		t.Fatal("a zero seed must be refused")
	}
}

// Real templates rendered on two dates: exactly those reading the clock
// render differently.
func TestChatTemplateRenderVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/v1/task/v1_chat_template_render_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name          string   `json:"name"`
			UsesStrftime  bool     `json:"uses_strftime_now"`
			TimeDependent bool     `json:"time_dependent"`
			Rendered      []string `json:"rendered"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) < 3 {
		t.Fatalf("vectors: %v", err)
	}
	dependent := 0
	for _, v := range file.Vectors {
		if v.UsesStrftime != v.TimeDependent || (v.Rendered[0] != v.Rendered[1]) != v.TimeDependent {
			t.Fatalf("%s: strftime_now %v, time dependent %v", v.Name, v.UsesStrftime, v.TimeDependent)
		}
		if v.TimeDependent {
			dependent++
		}
	}
	if dependent == 0 || dependent == len(file.Vectors) {
		t.Fatal("the vectors must hold both kinds")
	}
	if !ChatTemplateTimeDependent("{{ strftime_now('%d %b %Y') }}") || ChatTemplateTimeDependent("{% set date_string = '26 Jul 2024' %}") {
		t.Fatal("ChatTemplateTimeDependent")
	}
}
