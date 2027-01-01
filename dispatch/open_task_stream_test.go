package dispatch

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenTaskStreamVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "open_task_stream_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Method       string `json:"method"`
		Endpoint     string `json:"endpoint"`
		BodyDomain   string `json:"body_domain"`
		Header       string `json:"capability_header"`
		HeaderValues []struct {
			Header   string `json:"header"`
			Declared uint64 `json:"declared_bytes"`
		} `json:"header_values"`
		Example struct {
			SessionID      string `json:"session_id_hex"`
			OrderSequence  uint64 `json:"order_sequence"`
			TaskHash       string `json:"task_hash_hex"`
			UserAddress    string `json:"user_address_hex"`
			InputSize      uint64 `json:"input_size_bytes"`
			InputHash      string `json:"input_hash_hex"`
			InputMediaType string `json:"input_media_type"`
			IdempotencyKey string `json:"idempotency_key"`
			TaskID         string `json:"task_id_hex"`
			BodyDigest     string `json:"body_digest_hex"`
		} `json:"example_body"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Method != MethodOpenTaskStream || fixture.Endpoint != EndpointOpenTaskStream || fixture.BodyDomain != DomainSDKBodyOpenTaskV1 ||
		fixture.Header != OpenTaskStreamCapabilityHeader || EndpointOpenTaskStream != "/nexus.v1.IngressAPI/"+MethodOpenTaskStream {
		t.Fatal("the fixture and the constants differ")
	}
	if len(fixture.HeaderValues) == 0 {
		t.Fatal("no header values")
	}
	for _, row := range fixture.HeaderValues {
		if got := ParseOpenTaskStreamCapability(row.Header); got != row.Declared {
			t.Errorf("header %q declares %d, want %d", row.Header, got, row.Declared)
		}
		if row.Declared != 0 && FormatOpenTaskStreamCapability(row.Declared) != row.Header {
			t.Errorf("%d bytes are declared as %q", row.Declared, FormatOpenTaskStreamCapability(row.Declared))
		}
	}
	if RecommendedOpenTaskStreamMaxInputBytes > MaxInlineInputBytes || FormatOpenTaskStreamCapability(MaxInlineInputBytes+1) != "" {
		t.Fatal("the bound is within the ceiling of inline input")
	}
	var taskHash, sessionID, inputHash [32]byte
	var user [20]byte
	for _, field := range []struct {
		dst []byte
		hex string
	}{{taskHash[:], fixture.Example.TaskHash}, {sessionID[:], fixture.Example.SessionID}, {inputHash[:], fixture.Example.InputHash}, {user[:], fixture.Example.UserAddress}} {
		value := hexBytes(t, field.hex)
		if len(value) != len(field.dst) {
			t.Fatalf("%s has the wrong length", field.hex)
		}
		copy(field.dst, value)
	}
	digest := OpenTaskBodyDigest(taskHash, sessionID, fixture.Example.OrderSequence, user, fixture.Example.InputSize, inputHash, fixture.Example.InputMediaType, fixture.Example.IdempotencyKey)
	if hex.EncodeToString(digest[:]) != fixture.Example.BodyDigest {
		t.Fatalf("body digest %x", digest)
	}
	taskID := HashFields("TRUEOPEN_TASK_ID_V1", sessionID[:], Uint64(fixture.Example.OrderSequence))
	if hex.EncodeToString(taskID[:]) != fixture.Example.TaskID {
		t.Fatalf("task id %x", taskID)
	}
}
