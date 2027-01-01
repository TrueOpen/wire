package dispatch

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestOutputVoucherDigestMatchesTheVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/v1/task/output_voucher_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			Name   string `json:"name"`
			Domain string `json:"domain"`
			Digest string `json:"digest_hex"`
			Fields []struct {
				Name  string `json:"name"`
				UTF8  string `json:"utf8"`
				Hex   string `json:"hex"`
				Value uint64 `json:"value"`
				Bool  bool   `json:"bool"`
			} `json:"fields"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, vector := range doc.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			var voucher OutputVoucher
			seen := 0
			for _, field := range vector.Fields {
				seen++
				switch field.Name {
				case "schema_version":
					if field.Value != 1 {
						t.Fatalf("schema_version %d", field.Value)
					}
				case "chain_id":
					voucher.ChainID = field.UTF8
				case "session_id":
					copy(voucher.SessionID[:], hexBytes(t, field.Hex))
				case "order_sequence":
					voucher.OrderSequence = field.Value
				case "task_hash":
					copy(voucher.TaskHash[:], hexBytes(t, field.Hex))
				case "dispatch_ticket_hash":
					copy(voucher.DispatchTicketHash[:], hexBytes(t, field.Hex))
				case "cumulative_tokens":
					voucher.CumulativeTokens = field.Value
				case "final":
					voucher.Final = field.Bool
				default:
					t.Fatalf("unknown field %s", field.Name)
				}
			}
			digest := voucher.Digest()
			if seen != 8 || vector.Domain != DomainOutputVoucherV1 || hex.EncodeToString(digest[:]) != vector.Digest {
				t.Fatalf("%d fields, domain %s, digest %x, want %s", seen, vector.Domain, digest, vector.Digest)
			}
		})
	}
}

func TestOutputVoucherRowSelection(t *testing.T) {
	rows := []OutputVoucherRow{
		{EffectiveHeight: 100, Mode: OutputVoucherOptional, GraceTokens: 128},
		{EffectiveHeight: 200, Mode: OutputVoucherRequired, GraceTokens: 64},
		{EffectiveHeight: 300},
	}
	for _, tc := range []struct {
		earliest, bound uint64
		want            OutputVoucherRow
	}{
		{0, 0, OutputVoucherRow{}},
		{99, 1, OutputVoucherRow{}},
		{100, 1, rows[0]},
		{1, 100, rows[0]},
		{199, 199, rows[0]},
		{150, 200, rows[1]},
		{200, 150, rows[1]},
		{300, 1, rows[2]},
		{1 << 62, 1, rows[2]},
	} {
		if got := OutputVoucherRowAt(rows, OutputVoucherRuleHeight(tc.earliest, tc.bound)); got != tc.want {
			t.Errorf("%d/%d: %+v", tc.earliest, tc.bound, got)
		}
	}
	if got := OutputVoucherRowAt(nil, 5); got != (OutputVoucherRow{}) {
		t.Errorf("no rows: %+v", got)
	}
}
