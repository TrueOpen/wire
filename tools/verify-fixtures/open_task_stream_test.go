package main

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/TrueOpen/wire/tools/internal/eip712"
)

// The OpenTaskStream requests are the OpenTask request of account_signing_v1.json
// under another method: the same order, task and body, and a signature that
// authorizes only the method it names.
func TestOpenTaskStreamRequestVectors(t *testing.T) {
	doc := loadIntegratedFixture(t, "task", "open_task_stream_v1.json")
	account := loadIntegratedFixture(t, "shared", "account_signing_v1.json")
	section := func(name string) map[string]any { return account[name].(map[string]any) }
	openTask := section("sdk_request")
	base := openTask["message"].(map[string]any)
	if doc["method"] != "OpenTaskStream" || doc["endpoint"] != "/nexus.v1.IngressAPI/OpenTaskStream" || doc["body_domain"] != sdkBodyDomains["OpenTask"] {
		t.Fatal("OpenTaskStream signs the OpenTask body under its own method and endpoint")
	}
	user := account["account"].(map[string]any)["address_bytes"].(string)
	sessionKey := account["session_key"].(map[string]any)["address_bytes"].(string)
	grantHash := section("session_grant")["hash_struct"].(string)
	nonces := map[string]bool{base["requestNonce"].(string): true}
	for name, want := range map[string]struct{ signer, recovered, grantHash string }{
		"wallet_request":  {"account", user, "0000000000000000000000000000000000000000000000000000000000000000"},
		"session_request": {"session_key", sessionKey, grantHash},
	} {
		request := doc[name].(map[string]any)
		message := request["message"].(map[string]any)
		if message["method"] != doc["method"] || message["endpoint"] != doc["endpoint"] {
			t.Fatalf("%s: wrong method or endpoint", name)
		}
		for _, field := range []string{"chainId", "sessionId", "taskId", "bodyDigest"} {
			if message[field] != base[field] {
				t.Fatalf("%s: %s is not that of the OpenTask request", name, field)
			}
		}
		if message["sessionGrantHash"] != want.grantHash || request["signer"] != want.signer || request["recovered_address"] != want.recovered {
			t.Fatalf("%s: must be signed by %s", name, want.signer)
		}
		if request["encode_type"] != openTask["encode_type"] {
			t.Fatalf("%s: the typed data is SDKRequest", name)
		}
		if recoverSection(t, request) != want.recovered {
			t.Fatalf("%s: the signature does not recover to %s", name, want.signer)
		}
		if nonces[message["requestNonce"].(string)] {
			t.Fatalf("%s: the request nonce is used by another vector", name)
		}
		nonces[message["requestNonce"].(string)] = true
	}

	// A signature made for OpenTask does not authorize OpenTaskStream.
	other := doc["other_method"].(map[string]any)
	if other["open_task_signing_digest"] != openTask["signing_digest"] || other["open_task_signature_65"] != openTask["signature_65"] {
		t.Fatal("other_method does not quote the OpenTask request")
	}
	renamed := map[string]any{}
	for key, value := range base {
		renamed[key] = value
	}
	renamed["method"], renamed["endpoint"] = doc["method"], doc["endpoint"]
	domain := openTask["domain"].(map[string]any)
	separator, err := (eip712.Domain{Name: domain["name"].(string), Version: domain["version"].(string), ChainID: domain["chain_id"].(string)}).Separator()
	if err != nil {
		t.Fatal(err)
	}
	primary, types, err := eip712.ParseEncodeType(openTask["encode_type"].(string))
	if err != nil {
		t.Fatal(err)
	}
	body, err := types.HashStruct(primary, renamed)
	if err != nil {
		t.Fatal(err)
	}
	digest := eip712.SigningDigest(separator, body)
	if hex.EncodeToString(digest[:]) != other["open_task_stream_signing_digest"] || other["open_task_stream_signing_digest"] == other["open_task_signing_digest"] {
		t.Fatal("the two methods must sign different digests of the same request")
	}
	signature, err := hex.DecodeString(other["open_task_signature_65"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if recovered, err := eip712.Recover(digest, signature); err == nil && hex.EncodeToString(recovered[:]) == other["signer_address_bytes"] {
		t.Fatal("an OpenTask signature authorizes OpenTaskStream")
	}

	// The example body and task id, from the values listed.
	example := doc["example_body"].(map[string]any)
	raw := func(name string) []byte {
		t.Helper()
		out, err := hex.DecodeString(example[name].(string))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	u64 := func(name string) []byte {
		return binary.BigEndian.AppendUint64(nil, uint64(numberInt(t, example[name])))
	}
	input := []byte(example["input_utf8"].(string))
	if numberInt(t, example["input_size_bytes"]) != int64(len(input)) {
		t.Fatal("input_size_bytes is not the length of input_utf8")
	}
	if got := hFieldsDigest("TRUEOPEN_TASK_ID_V1", raw("session_id_hex"), u64("order_sequence")); got != example["task_id_hex"] {
		t.Fatalf("task id %s", got)
	}
	if got := hFieldsDigest(sdkBodyDomains["OpenTask"], raw("task_hash_hex"), raw("session_id_hex"), u64("order_sequence"), raw("user_address_hex"),
		u64("input_size_bytes"), raw("input_hash_hex"), []byte(example["input_media_type"].(string)), []byte(example["idempotency_key"].(string))); got != example["body_digest_hex"] {
		t.Fatalf("body digest %s", got)
	}
}
