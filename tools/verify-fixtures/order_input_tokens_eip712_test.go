package main

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"testing"

	"github.com/TrueOpen/wire/tools/internal/eip712"
)

func TestOrderInputTokensEIP712Vector(t *testing.T) {
	const domainName = "TrueOpen Order Input Tokens"
	const domainType = "EIP712Domain(string name,string version,uint256 chainId)"
	const messageType = "OrderInputTokens(string chainId,bytes32 orderDigest,uint64 inputTokenCount,bytes32 attestationDigest)"
	const statementDomain = "TRUEOPEN_ORDER_INPUT_TOKENS_V1"
	doc := loadIntegratedFixture(t, "task", "order_input_tokens_eip712_v1.json")
	domain := doc["domain"].(map[string]any)
	if domain["name"] != domainName || domain["version"] != "1" || domain["encode_type"] != domainType || doc["encode_type"] != messageType {
		t.Fatal("wrong input token EIP-712 domain or type")
	}
	primary, types, err := eip712.ParseEncodeType(messageType)
	if err != nil || doc["primary_type"] != primary {
		t.Fatalf("primary type: %s, %v", primary, err)
	}
	message := doc["message"].(map[string]any)
	attestation := doc["attestation"].(map[string]any)
	if attestation["signature_scheme"] != "eip712" || attestation["signature_chain_id"] != domain["chain_id"] ||
		attestation["user_signature"] != doc["signature"] || attestation["chain_id"] != message["chainId"] ||
		attestation["input_token_count"] != message["inputTokenCount"] || attestation["order_digest"] != message["orderDigest"] {
		t.Fatal("wire attestation and EIP-712 vector disagree")
	}
	statement := integratedVector(t, loadIntegratedFixture(t, "task", "order_input_tokens_v1.json"), statementDomain)
	if statement["digest_hex"] != message["attestationDigest"] {
		t.Fatal("signature must bind the published statement digest")
	}
	fields := statement["fields"].([]any)
	inputDigest := func(msg map[string]any) [32]byte {
		t.Helper()
		preimage, err := encodeHFields(statementDomain, []any{
			fields[0],
			map[string]any{"type": "string", "utf8": msg["chainId"]},
			map[string]any{"type": "bytes", "hex": msg["orderDigest"]},
			map[string]any{"type": "uint64", "value": msg["inputTokenCount"]},
		})
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(preimage)
	}
	signingDigest := func(chainID string, msg map[string]any) (separator, body, digest [32]byte) {
		t.Helper()
		separator, err := (eip712.Domain{Name: domainName, Version: "1", ChainID: chainID}).Separator()
		if err != nil {
			t.Fatal(err)
		}
		body, err = types.HashStruct(primary, msg)
		if err != nil {
			t.Fatal(err)
		}
		return separator, body, eip712.SigningDigest(separator, body)
	}
	chainID := domain["chain_id"].(string)
	statementDigest := inputDigest(message)
	separator, body, digest := signingDigest(chainID, message)
	if hex.EncodeToString(statementDigest[:]) != message["attestationDigest"] || hex.EncodeToString(separator[:]) != domain["domain_separator"] ||
		hex.EncodeToString(body[:]) != doc["hash_struct"] || hex.EncodeToString(digest[:]) != doc["signing_digest"] {
		t.Fatal("input token typed data digest mismatch")
	}
	signature, err := hex.DecodeString(doc["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	address, err := eip712.Recover(digest, signature)
	if err != nil || hex.EncodeToString(address[:]) != doc["signer"].(map[string]any)["eth_address"] {
		t.Fatalf("unexpected input token signer: %x, %v", address, err)
	}
	for _, raw := range doc["negative_cases"].([]any) {
		row := raw.(map[string]any)
		t.Run(row["name"].(string), func(t *testing.T) {
			changed := maps.Clone(message)
			negativeChainID := chainID
			if value, ok := row["signature_chain_id"].(string); ok {
				negativeChainID = value
			}
			if value, ok := row["input_token_count"].(string); ok {
				changed["inputTokenCount"] = value
				sum := inputDigest(changed)
				changed["attestationDigest"] = hex.EncodeToString(sum[:])
			}
			_, _, otherDigest := signingDigest(negativeChainID, changed)
			if otherDigest == digest || hex.EncodeToString(otherDigest[:]) != row["signing_digest"] {
				t.Fatal("negative case digest mismatch")
			}
			if recovered, err := eip712.Recover(otherDigest, signature); err == nil && recovered == address {
				t.Fatal("input token signature authorizes a modified statement")
			}
		})
	}
}
