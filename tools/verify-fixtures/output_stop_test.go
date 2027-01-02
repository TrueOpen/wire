package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/TrueOpen/wire/tools/internal/eip712"
)

// The output stop vectors are vouchers of output_voucher_eip712_v1.json: the
// final one as published, and changed copies of it. signing_digest and
// signature_valid of each row are recomputed here.
func TestOutputStopVectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "output_stop_v1.json")
	source := loadIntegratedFixture(t, "task", "output_voucher_eip712_v1.json")
	if doc["source"] != "task/output_voucher_eip712_v1.json" {
		t.Fatal("the vectors name another source")
	}
	domain := source["domain"].(map[string]any)
	primary, types, err := eip712.ParseEncodeType(source["encode_type"].(string))
	if err != nil {
		t.Fatal(err)
	}
	signer := source["account"].(map[string]any)["address_bytes"].(string)
	if doc["signer_address_bytes"] != signer {
		t.Fatal("the signer is not the account of the voucher vectors")
	}
	published := map[string]map[string]any{}
	for _, raw := range source["vectors"].([]any) {
		vector := raw.(map[string]any)
		published[vector["name"].(string)] = vector
	}
	rows := map[string]map[string]any{}
	valid, invalid := 0, 0
	for _, raw := range doc["vouchers"].([]any) {
		row := raw.(map[string]any)
		name := row["name"].(string)
		rows[name] = row
		message, signed := row["message"].(map[string]any)
		if !signed {
			if _, has := row["signature_valid"]; has {
				t.Fatalf("%s: signature_valid without a message", name)
			}
			continue
		}
		preimage, err := encodeHFields("TRUEOPEN_OUTPUT_VOUCHER_V1", []any{
			map[string]any{"type": "uint32", "value": "1"},
			map[string]any{"type": "string", "utf8": message["chainId"]},
			map[string]any{"type": "bytes", "hex": message["sessionId"]},
			map[string]any{"type": "uint64", "value": message["orderSequence"]},
			map[string]any{"type": "bytes", "hex": message["taskHash"]},
			map[string]any{"type": "bytes", "hex": message["dispatchTicketHash"]},
			map[string]any{"type": "uint64", "value": message["cumulativeTokens"]},
			map[string]any{"type": "bool", "bool": message["isFinal"]},
		})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(preimage)
		if hex.EncodeToString(sum[:]) != message["voucherDigest"] || message["voucherDigest"] != row["voucher_digest_hex"] {
			t.Fatalf("%s: voucher digest mismatch", name)
		}
		separator, err := (eip712.Domain{Name: domain["name"].(string), Version: domain["version"].(string), ChainID: domain["chain_id"].(string)}).Separator()
		if err != nil {
			t.Fatal(err)
		}
		body, err := types.HashStruct(primary, message)
		if err != nil {
			t.Fatal(err)
		}
		digest := eip712.SigningDigest(separator, body)
		if hex.EncodeToString(digest[:]) != row["signing_digest"] {
			t.Fatalf("%s: signing digest mismatch", name)
		}
		signature, err := hex.DecodeString(row["signature_65"].(string))
		if err != nil {
			t.Fatal(err)
		}
		address, err := eip712.Recover(digest, signature)
		recovers := err == nil && hex.EncodeToString(address[:]) == signer
		if recovers != row["signature_valid"].(bool) {
			t.Fatalf("%s: signature_valid is %v, the signature recovers to the signer: %v", name, row["signature_valid"], recovers)
		}
		if recovers {
			valid++
		} else {
			invalid++
		}
	}
	if valid < 2 || invalid < 2 {
		t.Fatalf("%d valid and %d invalid signatures", valid, invalid)
	}
	// The same bytes as the voucher vectors: digest, signing digest and signature.
	for row, vector := range map[string]string{"final_voucher": "output_voucher_v1_final", "not_final": "output_voucher_v1"} {
		got, want := rows[row], published[vector]
		if got == nil || want == nil {
			t.Fatalf("%s or %s is missing", row, vector)
		}
		if got["voucher_digest_hex"] != want["message"].(map[string]any)["voucherDigest"] || got["signing_digest"] != want["signing_digest"] ||
			got["signature_65"] != want["signature_65"] || got["signature_valid"] != true {
			t.Fatalf("%s is not the vector %s", row, vector)
		}
	}
	if rows["final_voucher"]["output_stop"] != true || rows["not_final"]["output_stop"] != false || rows["tokens_changed"]["signature_valid"] != false {
		t.Fatal("the final voucher is an output stop, the other is not, and a changed count breaks the signature")
	}
}
