package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

var bn254FrModulus = func() *big.Int {
	v, ok := new(big.Int).SetString("21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)
	if !ok {
		panic("invalid BN254 Fr modulus")
	}
	return v
}()

func TestIsolatedSessionOwnerProofVectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "isolated_session_owner_proof_v1.json")
	vectors, ok := doc["vectors"].([]any)
	if !ok || len(vectors) != 2 {
		t.Fatalf("expected 2 isolated session owner proof vectors, got %v", len(vectors))
	}

	for _, raw := range vectors {
		vec := raw.(map[string]any)
		name := vec["name"].(string)
		t.Run(name, func(t *testing.T) {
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
			if len(pubBytes) != 33 {
				t.Fatalf("owner_pubkey must be 33 bytes, got %d", len(pubBytes))
			}
			if !bytes.Equal(pubBytes, priv.PubKey().SerializeCompressed()) {
				t.Fatalf("owner_pubkey does not match owner_private_key_hex")
			}

			pub, err := secp256k1.ParsePubKey(pubBytes)
			if err != nil {
				t.Fatalf("parse owner_pubkey: %v", err)
			}
			uncompressed := pub.SerializeUncompressed()
			keccak := sha3.NewLegacyKeccak256()
			keccak.Write(uncompressed[1:])
			wantAddr := keccak.Sum(nil)[12:]
			if gotAddr := fieldHex("owner_address"); !bytes.Equal(gotAddr, wantAddr) {
				t.Fatalf("owner_address = %x, want %x", gotAddr, wantAddr)
			}

			for _, rf := range fields {
				fm := rf.(map[string]any)
				if fm["name"] == "refund_kind" {
					var isShield bool
					switch v := fm["value"].(type) {
					case json.Number:
						isShield = v.String() == "2"
					case float64:
						isShield = v == 2
					}
					if isShield {
						rt := fieldHex("refund_target")
						if len(rt) != 32 {
							t.Fatalf("SHIELD_NOTE refund_target must be 32 bytes, got %d", len(rt))
						}
						val := new(big.Int).SetBytes(rt)
						if val.Sign() == 0 || val.Cmp(bn254FrModulus) >= 0 {
							t.Fatalf("SHIELD_NOTE refund_target %x must satisfy 0 < x < BN254 r", rt)
						}
					}
				}
			}

			digest, err := hex.DecodeString(vec["digest_hex"].(string))
			if err != nil || len(digest) != 32 {
				t.Fatalf("invalid digest_hex: %v", err)
			}
			sigBytes, err := hex.DecodeString(vec["owner_proof_signature_hex"].(string))
			if err != nil || len(sigBytes) != 64 {
				t.Fatalf("owner_proof_signature_hex must be 64 bytes, got %d (%v)", len(sigBytes), err)
			}

			var r, s secp256k1.ModNScalar
			if overflow := r.SetByteSlice(sigBytes[:32]); overflow || r.IsZero() {
				t.Fatalf("invalid signature R")
			}
			if overflow := s.SetByteSlice(sigBytes[32:64]); overflow || s.IsZero() {
				t.Fatalf("invalid signature S")
			}
			if s.IsOverHalfOrder() {
				t.Fatalf("signature S must be low-S canonical")
			}
			sig := ecdsa.NewSignature(&r, &s)
			if !sig.Verify(digest, pub) {
				t.Fatalf("owner proof signature failed verification")
			}

			badDigest := append([]byte(nil), digest...)
			badDigest[0] ^= 0x01
			if sig.Verify(badDigest, pub) {
				t.Fatalf("owner proof signature unexpectedly verified tampered digest")
			}

			for _, tr := range vec["tamper"].([]any) {
				tm := tr.(map[string]any)
				td, err := hex.DecodeString(tm["digest_hex"].(string))
				if err != nil || len(td) != 32 {
					t.Fatalf("invalid tamper digest for %v: %v", tm["name"], err)
				}
				if sig.Verify(td, pub) {
					t.Fatalf("owner proof signature unexpectedly verified tampered case %v", tm["name"])
				}
			}
		})
	}

	negatives, ok := doc["negative_cases"].([]any)
	if !ok || len(negatives) < 3 {
		t.Fatalf("expected at least 3 negative cases")
	}
	for _, nr := range negatives {
		nm := nr.(map[string]any)
		if amt, ok := nm["amount"].(string); ok {
			if _, err := strconv.ParseUint(amt, 10, 64); err == nil {
				t.Fatalf("negative overflow case %v unexpectedly parsed as uint64: %s", nm["name"], amt)
			}
		}
	}

	restCases, ok := doc["rest_refund_target_cases"].([]any)
	if !ok || len(restCases) < 3 {
		t.Fatalf("expected at least 3 rest_refund_target_cases")
	}
	for _, rr := range restCases {
		rm := rr.(map[string]any)
		obj := rm["json"].(map[string]any)
		kind := obj["kind"].(string)
		expect := rm["expect"].(string)
		switch kind {
		case "SESSION_REFUND_KIND_V1_ACCOUNT":
			if _, hasNote := obj["note_commitment"]; hasNote {
				t.Fatalf("%v: account refund must omit note_commitment", rm["name"])
			}
			addr, _ := obj["account_address"].(string)
			hrp, raw, err := decodeBech32(addr)
			if err != nil {
				t.Fatalf("%v: invalid bech32 account_address %q: %v", rm["name"], addr, err)
			}
			if hrp != "trueopen" {
				t.Fatalf("%v: account_address hrp = %q, want trueopen", rm["name"], hrp)
			}
			if len(raw) != 20 {
				t.Fatalf("%v: account_address payload = %d bytes, want 20", rm["name"], len(raw))
			}
		case "SESSION_REFUND_KIND_V1_SHIELD_NOTE":
			if _, hasAddr := obj["account_address"]; hasAddr {
				t.Fatalf("%v: shield note refund must omit account_address", rm["name"])
			}
			note, _ := obj["note_commitment"].(string)
			validHash32 := strings.HasPrefix(note, "0x") && len(note) == 66
			if validHash32 {
				raw, err := hex.DecodeString(note[2:])
				validHash32 = err == nil && note == strings.ToLower(note)
				if validHash32 {
					val := new(big.Int).SetBytes(raw)
					validHash32 = val.Sign() > 0 && val.Cmp(bn254FrModulus) < 0
				}
			}
			if expect == "accept" && !validHash32 {
				t.Fatalf("%v: expected valid nonzero canonical BN254 Fr note_commitment, got %q", rm["name"], note)
			}
			if expect == "reject" && validHash32 {
				t.Fatalf("%v: expected invalid note_commitment, got %q", rm["name"], note)
			}
		default:
			t.Fatalf("unexpected refund kind %q", kind)
		}
	}
}
