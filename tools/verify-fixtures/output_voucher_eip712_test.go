package main

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"testing"

	"github.com/TrueOpen/wire/tools/internal/eip712"
)

func TestOutputVoucherEIP712Vectors(t *testing.T) {
	const domainName = "TrueOpen Output Voucher"
	const domainType = "EIP712Domain(string name,string version,uint256 chainId)"
	const messageType = "OutputVoucher(string chainId,bytes32 sessionId,uint64 orderSequence,bytes32 taskHash,bytes32 dispatchTicketHash,uint64 cumulativeTokens,bool isFinal,bytes32 voucherDigest)"
	const voucherDomain = "TRUEOPEN_OUTPUT_VOUCHER_V1"
	doc := loadIntegratedFixture(t, "task", "output_voucher_eip712_v1.json")
	domain := doc["domain"].(map[string]any)
	if domain["name"] != domainName || domain["version"] != "1" || domain["encode_type"] != domainType || doc["encode_type"] != messageType {
		t.Fatal("wrong output voucher EIP-712 domain or type")
	}
	primary, types, err := eip712.ParseEncodeType(messageType)
	if err != nil || doc["primary_type"] != primary {
		t.Fatalf("primary type: %s, %v", primary, err)
	}
	typeHash := types.TypeHash(primary)
	if hex.EncodeToString(typeHash[:]) != doc["type_hash"] {
		t.Fatal("type hash mismatch")
	}
	account := doc["account"].(map[string]any)
	key, err := eip712.ParseKey(account["private_key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	signer := key.Address()
	if hex.EncodeToString(signer[:]) != account["address_bytes"] {
		t.Fatal("account address mismatch")
	}

	published := map[string]map[string]any{}
	for _, raw := range loadIntegratedFixture(t, "task", "output_voucher_v1.json")["vectors"].([]any) {
		vector := raw.(map[string]any)
		if vector["domain"] != voucherDomain {
			t.Fatalf("vector %v has domain %v", vector["name"], vector["domain"])
		}
		published[vector["name"].(string)] = vector
	}
	voucherDigest := func(msg map[string]any) string {
		t.Helper()
		preimage, err := encodeHFields(voucherDomain, []any{
			map[string]any{"type": "uint32", "value": "1"},
			map[string]any{"type": "string", "utf8": msg["chainId"]},
			map[string]any{"type": "bytes", "hex": msg["sessionId"]},
			map[string]any{"type": "uint64", "value": msg["orderSequence"]},
			map[string]any{"type": "bytes", "hex": msg["taskHash"]},
			map[string]any{"type": "bytes", "hex": msg["dispatchTicketHash"]},
			map[string]any{"type": "uint64", "value": msg["cumulativeTokens"]},
			map[string]any{"type": "bool", "bool": msg["isFinal"]},
		})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(preimage)
		return hex.EncodeToString(sum[:])
	}
	signingDigest := func(chainID string, msg map[string]any) (body, digest [32]byte) {
		t.Helper()
		separator, err := (eip712.Domain{Name: domainName, Version: "1", ChainID: chainID}).Separator()
		if err != nil {
			t.Fatal(err)
		}
		body, err = types.HashStruct(primary, msg)
		if err != nil {
			t.Fatal(err)
		}
		return body, eip712.SigningDigest(separator, body)
	}
	chainID := domain["chain_id"].(string)
	separator, err := (eip712.Domain{Name: domainName, Version: "1", ChainID: chainID}).Separator()
	if err != nil || hex.EncodeToString(separator[:]) != domain["domain_separator"] {
		t.Fatalf("domain separator mismatch: %v", err)
	}

	vectors := doc["vectors"].([]any)
	if len(vectors) != len(published) {
		t.Fatalf("%d signed vectors for %d vouchers", len(vectors), len(published))
	}
	var baseMessage map[string]any
	var baseDigest [32]byte
	var baseSignature []byte
	finals := map[bool]bool{}
	for _, raw := range vectors {
		vector := raw.(map[string]any)
		name := vector["name"].(string)
		message := vector["message"].(map[string]any)
		voucher := vector["voucher"].(map[string]any)
		statement := published[name]
		if statement == nil || statement["digest_hex"] != message["voucherDigest"] || voucherDigest(message) != message["voucherDigest"] {
			t.Fatalf("%s: the signature must bind the published voucher digest", name)
		}
		if len(voucher) != 11 || voucher["schema_version"].(interface{ String() string }).String() != "1" ||
			voucher["signature_scheme"] != "eip712" || voucher["signature_chain_id"] != chainID ||
			voucher["user_signature"] != vector["signature_65"] || voucher["chain_id"] != message["chainId"] ||
			voucher["session_id"] != message["sessionId"] || voucher["order_sequence"] != message["orderSequence"] ||
			voucher["task_hash"] != message["taskHash"] || voucher["dispatch_ticket_hash"] != message["dispatchTicketHash"] ||
			voucher["cumulative_tokens"] != message["cumulativeTokens"] || voucher["final"] != message["isFinal"] {
			t.Fatalf("%s: wire voucher and EIP-712 message disagree", name)
		}
		body, digest := signingDigest(chainID, message)
		if hex.EncodeToString(body[:]) != vector["hash_struct"] || hex.EncodeToString(digest[:]) != vector["signing_digest"] {
			t.Fatalf("%s: typed data digest mismatch", name)
		}
		signature, err := hex.DecodeString(vector["signature_65"].(string))
		if err != nil {
			t.Fatal(err)
		}
		address, err := eip712.Recover(digest, signature)
		if err != nil || address != signer || hex.EncodeToString(address[:]) != vector["recovered_address"] {
			t.Fatalf("%s: unexpected signer %x, %v", name, address, err)
		}
		if hex.EncodeToString(key.Sign(digest)) != vector["signature_65"] {
			t.Fatalf("%s: not the RFC 6979 signature of the account", name)
		}
		finals[message["isFinal"].(bool)] = true
		if name == "output_voucher_v1" {
			baseMessage, baseDigest, baseSignature = message, digest, signature
		}
	}
	if baseMessage == nil || !finals[true] || !finals[false] {
		t.Fatal("the vectors need the base voucher and both values of final")
	}

	members := map[string]string{
		"cumulativeTokens": "uint64", "isFinal": "bool", "dispatchTicketHash": "bytes32", "taskHash": "bytes32",
		"orderSequence": "uint64", "sessionId": "bytes32", "chainId": "string",
	}
	negatives := doc["negative_cases"].([]any)
	if len(negatives) == 0 {
		t.Fatal("no negative cases")
	}
	for _, raw := range negatives {
		row := raw.(map[string]any)
		t.Run(row["name"].(string), func(t *testing.T) {
			changed := maps.Clone(baseMessage)
			negativeChainID := chainID
			edits := 0
			for key, value := range row {
				switch {
				case key == "name" || key == "signing_digest":
				case key == "signature_chain_id":
					negativeChainID = value.(string)
					edits++
				case members[key] != "":
					changed[key] = value
					edits++
				default:
					t.Fatalf("unknown key %s", key)
				}
			}
			if edits == 0 {
				t.Fatal("the case changes nothing")
			}
			changed["voucherDigest"] = voucherDigest(changed)
			_, otherDigest := signingDigest(negativeChainID, changed)
			if otherDigest == baseDigest || hex.EncodeToString(otherDigest[:]) != row["signing_digest"] {
				t.Fatal("negative case digest mismatch")
			}
			if recovered, err := eip712.Recover(otherDigest, baseSignature); err == nil && recovered == signer {
				t.Fatal("the signature authorizes a modified voucher")
			}
		})
	}
}

// The receipt vector with a voucher is the base vector with one more field, whose
// value is a published voucher digest.
func TestInferReceiptOutputVoucherHash(t *testing.T) {
	vectors := map[string]map[string]any{}
	for _, raw := range loadIntegratedFixture(t, "task", "infer_receipt_v3.json")["vectors"].([]any) {
		vector := raw.(map[string]any)
		vectors[vector["name"].(string)] = vector
	}
	base, with := vectors["infer_receipt_v3"], vectors["infer_receipt_v3_output_voucher"]
	if base == nil || with == nil {
		t.Fatal("infer_receipt_v3.json must publish the base vector and the one with a voucher")
	}
	baseFields, withFields := base["fields"].([]any), with["fields"].([]any)
	if len(withFields) != len(baseFields)+1 {
		t.Fatalf("%d fields with a voucher, %d without", len(withFields), len(baseFields))
	}
	for i := range baseFields {
		a, b := baseFields[i].(map[string]any), withFields[i].(map[string]any)
		if !maps.Equal(a, b) {
			t.Fatalf("the vectors also differ in %v", a["name"])
		}
	}
	last := withFields[len(baseFields)].(map[string]any)
	var voucher map[string]any
	for _, raw := range loadIntegratedFixture(t, "task", "output_voucher_v1.json")["vectors"].([]any) {
		if vector := raw.(map[string]any); vector["name"] == "output_voucher_v1_of_receipt" {
			voucher = vector
		}
	}
	if voucher == nil || last["name"] != "output_voucher_hash" || last["type"] != "bytes" || last["hex"] != voucher["digest_hex"] {
		t.Fatal("the last field must be the digest of output_voucher_v1_of_receipt")
	}
	for _, name := range []string{"task_hash", "dispatch_ticket_hash"} {
		if integratedField(t, voucher, name)["hex"] != integratedField(t, base, name)["hex"] {
			t.Fatalf("the voucher is for another %s", name)
		}
	}
	if fieldUint(t, integratedField(t, voucher, "cumulative_tokens")) != fieldUint(t, integratedField(t, base, "generated_token_count")) {
		t.Fatal("the voucher count differs from the receipt count")
	}
	basePreimage, withPreimage := base["preimage_hex"].(string), with["preimage_hex"].(string)
	if len(withPreimage) != len(basePreimage)+80 || withPreimage[:len(basePreimage)] != basePreimage || base["digest_hex"] == with["digest_hex"] {
		t.Fatal("the voucher hash must be framed after every other field")
	}
}
