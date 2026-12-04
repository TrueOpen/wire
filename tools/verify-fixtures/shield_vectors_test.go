package main

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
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
	if !ok || len(vectors) != 9 {
		t.Fatalf("expected 9 shield pool vectors, got %d", len(vectors))
	}

	seenDomains := map[string]int{}
	refundSalts := map[string]string{}
	var refundSaltSeq1Hex string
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

			if domain == "TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1" {
				fields := vec["fields"].([]any)
				fieldHex := func(fieldName string) []byte {
					for _, rf := range fields {
						fm := rf.(map[string]any)
						if fm["name"] == fieldName {
							b, err := hex.DecodeString(fm["hex"].(string))
							if err != nil {
								t.Fatalf("decode %s: %v", fieldName, err)
							}
							return b
						}
					}
					t.Fatalf("missing field %s", fieldName)
					return nil
				}

				privBytes, err := hex.DecodeString(vec["owner_private_key_hex"].(string))
				if err != nil {
					t.Fatalf("decode owner_private_key_hex: %v", err)
				}
				priv := secp256k1.PrivKeyFromBytes(privBytes)
				pubBytes := fieldHex("owner_pubkey")
				if !bytes.Equal(pubBytes, priv.PubKey().SerializeCompressed()) {
					t.Fatalf("owner_pubkey mismatch")
				}
				keccak := sha3.NewLegacyKeccak256()
				keccak.Write(priv.PubKey().SerializeUncompressed()[1:])
				if !bytes.Equal(fieldHex("owner_address"), keccak.Sum(nil)[12:]) {
					t.Fatalf("owner_address mismatch")
				}
				// refund_target must be a nonzero canonical BN254 Fr scalar < r.
				refundTarget := fieldHex("refund_target")
				if len(refundTarget) != 32 {
					t.Fatalf("refund_target must be 32 bytes")
				}
				rtVal := new(big.Int).SetBytes(refundTarget)
				if rtVal.Sign() == 0 || rtVal.Cmp(modulus) >= 0 {
					t.Fatalf("refund_target %x must be in (0, r)", refundTarget)
				}

				sigBytes, err := hex.DecodeString(vec["owner_proof_signature_hex"].(string))
				if err != nil || len(sigBytes) != 64 {
					t.Fatalf("owner_proof_signature_hex must be 64 bytes: %v", err)
				}
				var r, s secp256k1.ModNScalar
				if r.SetByteSlice(sigBytes[:32]) || r.IsZero() {
					t.Fatalf("invalid R")
				}
				if s.SetByteSlice(sigBytes[32:64]) || s.IsZero() || s.IsOverHalfOrder() {
					t.Fatalf("invalid or high-S signature")
				}
				sig := ecdsa.NewSignature(&r, &s)
				if !sig.Verify(digest, priv.PubKey()) {
					t.Fatalf("joint shielded owner proof signature failed verification")
				}
				return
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
				if name == "shield_refund_salt_seq_1" {
					refundSaltSeq1Hex = vec["fr_253_hex"].(string)
				}
			}
		})
	}

	requiredDomains := []string{
		"TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1",
		"TRUEOPEN_SHIELD_DEPOSIT_SESSION_BINDING_V1",
		"TRUEOPEN_SHIELD_MERGE_SPLIT_BINDING_V1",
		"TRUEOPEN_SHIELD_WITHDRAW_BINDING_V1",
		"TRUEOPEN_SHIELD_REFUND_SALT_V1",
		"TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1",
	}
	for _, d := range requiredDomains {
		if seenDomains[d] == 0 {
			t.Errorf("missing vector coverage for domain %s", d)
		}
	}

	// Verify Poseidon golden vector canonical BN254 Fr bounds and leaf-index nullifier separation.
	pv := doc["poseidon_vectors"].(map[string]any)
	keys := pv["keys"].(map[string]any)
	merkle := pv["merkle_depth_32"].(map[string]any)
	leaf0 := merkle["leaf_0"].(map[string]any)
	leaf1 := merkle["leaf_1_refund_same_rho"].(map[string]any)

	checkFr := func(label, hexStr string) []byte {
		b, err := hex.DecodeString(hexStr)
		if err != nil || len(b) != 32 {
			t.Fatalf("%s: invalid 32-byte hex %q", label, hexStr)
		}
		if new(big.Int).SetBytes(b).Cmp(modulus) >= 0 {
			t.Fatalf("%s: value %s >= BN254 r", label, hexStr)
		}
		return b
	}
	for _, k := range []string{"sk_hex", "rho_hex", "pk_hex", "nk_hex", "note_secret_hex", "owner_binding_hex"} {
		checkFr("poseidon.keys."+k, keys[k].(string))
	}
	for _, k := range []string{"empty_tree_root_hex", "zero_level_1_hex", "root_after_leaf0_hex", "root_after_leaf1_hex"} {
		checkFr("poseidon.merkle."+k, merkle[k].(string))
	}
	nf0 := checkFr("leaf0.nullifier", leaf0["nullifier_hex"].(string))
	nf1 := checkFr("leaf1.nullifier", leaf1["nullifier_hex"].(string))
	if bytes.Equal(nf0, nf1) {
		t.Fatalf("distinct leaf indices with same rho must produce distinct nullifiers")
	}
	if leaf1["salt_hex"].(string) != refundSaltSeq1Hex {
		t.Fatalf("leaf1 refund salt %s does not match shield_refund_salt_seq_1 %s", leaf1["salt_hex"], refundSaltSeq1Hex)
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
