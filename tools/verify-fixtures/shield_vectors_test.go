package main

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"
)

func TestShieldPoolVectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "shield", "shield_pool_v1.json")

	modulusDec, ok := doc["bn254_fr_modulus_decimal"].(string)
	if !ok {
		t.Fatalf("missing bn254_fr_modulus_decimal")
	}
	modulus, ok := new(big.Int).SetString(modulusDec, 10)
	if !ok {
		t.Fatalf("invalid bn254_fr_modulus_decimal %q", modulusDec)
	}
	modulusHex, ok := doc["bn254_fr_modulus_hex"].(string)
	if !ok {
		t.Fatalf("missing bn254_fr_modulus_hex")
	}
	modulusBytes, err := hex.DecodeString(modulusHex)
	if err != nil || len(modulusBytes) != 32 {
		t.Fatalf("invalid bn254_fr_modulus_hex: %v", err)
	}
	if new(big.Int).SetBytes(modulusBytes).Cmp(modulus) != 0 {
		t.Fatalf("bn254_fr_modulus_hex does not match decimal modulus")
	}

	vectors, ok := doc["vectors"].([]any)
	if !ok || len(vectors) != 8 {
		t.Fatalf("expected 8 shield pool vectors, got %d", len(vectors))
	}

	seenDomains := map[string]int{}
	refundSalts := map[string]string{}
	for _, raw := range vectors {
		vec := raw.(map[string]any)
		name := vec["name"].(string)
		domain := vec["domain"].(string)
		seenDomains[domain]++

		t.Run(name, func(t *testing.T) {
			digest, err := hex.DecodeString(vec["digest_hex"].(string))
			if err != nil || len(digest) != 32 {
				t.Fatalf("invalid digest_hex: %v", err)
			}
			wantFrBytes := append([]byte(nil), digest...)
			wantFrBytes[0] &= 0x1f

			gotFrBytes, err := hex.DecodeString(vec["fr_253_hex"].(string))
			if err != nil || len(gotFrBytes) != 32 {
				t.Fatalf("invalid fr_253_hex: %v", err)
			}
			if !bytes.Equal(gotFrBytes, wantFrBytes) {
				t.Fatalf("fr_253_hex = %x, want %x", gotFrBytes, wantFrBytes)
			}

			frVal := new(big.Int).SetBytes(gotFrBytes)
			if frVal.Cmp(modulus) >= 0 {
				t.Fatalf("fr_253_hex exceeds BN254 Fr modulus")
			}
			if gotDec := vec["fr_253_decimal"].(string); gotDec != frVal.String() {
				t.Fatalf("fr_253_decimal = %q, want %q", gotDec, frVal.String())
			}

			if domain == "TRUEOPEN_SHIELD_REFUND_SALT_V1" {
				if prev, dup := refundSalts[vec["fr_253_hex"].(string)]; dup {
					t.Fatalf("refund salt collision between %s and %s", prev, name)
				}
				refundSalts[vec["fr_253_hex"].(string)] = name
			}
		})
	}

	requiredDomains := []string{
		"TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1",
		"TRUEOPEN_SHIELD_DEPOSIT_SESSION_BINDING_V1",
		"TRUEOPEN_SHIELD_MERGE_SPLIT_BINDING_V1",
		"TRUEOPEN_SHIELD_WITHDRAW_BINDING_V1",
		"TRUEOPEN_SHIELD_REFUND_SALT_V1",
	}
	for _, d := range requiredDomains {
		if seenDomains[d] == 0 {
			t.Errorf("missing vector coverage for domain %s", d)
		}
	}

	boundaryCases, ok := doc["fr_boundary_cases"].([]any)
	if !ok || len(boundaryCases) < 5 {
		t.Fatalf("expected at least 5 fr_boundary_cases")
	}
	for _, raw := range boundaryCases {
		tc := raw.(map[string]any)
		name := tc["name"].(string)
		b, err := hex.DecodeString(tc["hex"].(string))
		if err != nil || len(b) != 32 {
			t.Fatalf("boundary case %s: invalid hex", name)
		}
		val := new(big.Int).SetBytes(b)
		inRange := val.Cmp(modulus) < 0
		expectAccept := tc["expect"].(string) == "accept"
		if inRange != expectAccept {
			t.Fatalf("boundary case %s: inRange=%v, expectAccept=%v", name, inRange, expectAccept)
		}
	}
}
