package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fixtureBytes struct {
	UTF8       *string `json:"utf8"`
	RepeatByte string  `json:"repeat_byte_hex"`
	Count      int     `json:"count"`
}

func (f *fixtureBytes) bytes(t *testing.T) []byte {
	t.Helper()
	if f == nil {
		return nil
	}
	if f.UTF8 != nil {
		return []byte(*f.UTF8)
	}
	one := hexBytes(t, f.RepeatByte)
	if len(one) != 1 {
		t.Fatalf("repeat_byte_hex %q is not one byte", f.RepeatByte)
	}
	return bytes.Repeat(one, f.Count)
}

type offerMediaInputFixture struct {
	HeaderValues []struct {
		Header   string `json:"header"`
		Declared uint64 `json:"declared_bytes"`
	} `json:"header_values"`
	TaskTypes []struct {
		TaskType uint32 `json:"task_type"`
		Text     bool   `json:"text_header"`
		Media    bool   `json:"media_header"`
	} `json:"task_types"`
	Cases []struct {
		Name         string        `json:"name"`
		TaskType     uint32        `json:"task_type"`
		TextHeader   string        `json:"inline_input_header"`
		MediaHeader  string        `json:"inline_media_input_header"`
		BuilderBound uint64        `json:"builder_bound_bytes"`
		OrderInput   *fixtureBytes `json:"order_input"`
		InputSize    uint64        `json:"input_size_bytes"`
		InputHash    string        `json:"input_hash_hex"`
		Sends        bool          `json:"builder_sends_inline"`
		Carried      *fixtureBytes `json:"offer_inline_input"`
		CarriedHash  string        `json:"offer_inline_input_sha256_hex"`
		Check        string        `json:"worker_input_check"`
	} `json:"cases"`
}

func TestOfferMediaInputVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "dispatch_offer_media_input_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture offerMediaInputFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.HeaderValues) == 0 || len(fixture.TaskTypes) == 0 || len(fixture.Cases) == 0 {
		t.Fatal("the fixture is empty")
	}
	for _, row := range fixture.HeaderValues {
		if got := ParseInlineMediaInputCapability(row.Header); got != row.Declared {
			t.Errorf("header %q declares %d, want %d", row.Header, got, row.Declared)
		}
		if row.Declared != 0 && FormatInlineMediaInputCapability(row.Declared) != row.Header {
			t.Errorf("%d bytes are declared as %q, want %q", row.Declared, FormatInlineMediaInputCapability(row.Declared), row.Header)
		}
	}
	for _, row := range fixture.TaskTypes {
		if InlineInputTaskType(row.TaskType) != row.Text || InlineMediaInputTaskType(row.TaskType) != row.Media {
			t.Errorf("task type %d: text %v, media %v", row.TaskType, InlineInputTaskType(row.TaskType), InlineMediaInputTaskType(row.TaskType))
		}
		if got := InlineOfferInputBound(row.TaskType, 11, 22); row.Text && got != 11 || row.Media && got != 22 || !row.Text && !row.Media && got != 0 {
			t.Errorf("task type %d is bounded by %d", row.TaskType, got)
		}
	}
	ticket := publishedTicket(t)
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			input := tc.OrderInput.bytes(t)
			sum := sha256.Sum256(input)
			if uint64(len(input)) != tc.InputSize || hex.EncodeToString(sum[:]) != tc.InputHash {
				t.Fatal("order_input is not the input the vector names")
			}
			declared := InlineOfferInputBound(tc.TaskType, ParseInlineInputCapability(tc.TextHeader), ParseInlineMediaInputCapability(tc.MediaHeader))
			sends := declared != 0 && tc.InputSize != 0 && tc.InputSize <= declared && tc.InputSize <= tc.BuilderBound
			if sends != tc.Sends {
				t.Fatalf("builder sends inline: %v, want %v", sends, tc.Sends)
			}
			if tc.Carried == nil {
				if tc.Check != "not_carried" || tc.Sends {
					t.Fatalf("an offer without the field is %q", tc.Check)
				}
				return
			}
			carried := tc.Carried.bytes(t)
			carriedSum := sha256.Sum256(carried)
			if hex.EncodeToString(carriedSum[:]) != tc.CarriedHash {
				t.Fatal("offer_inline_input is not the bytes the vector names")
			}
			// The offer and its frame pass strict decode whatever the bytes are:
			// the Worker, not the decoder, compares them with the order.
			offer := append(pbBytesField(1, ticket), pbBytesField(3, carried)...)
			if err := ValidateMessage("nexus.v1.DispatchOfferV1", offer); err != nil {
				t.Fatal(err)
			}
			if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", offerFrame(offer)); err != nil {
				t.Fatal(err)
			}
			err := VerifyInlineOfferInput(carried, tc.InputSize, sum[:])
			switch tc.Check {
			case "match":
				if err != nil || declared == 0 {
					t.Fatalf("declared %d, check %v", declared, err)
				}
			case "mismatch":
				if !errors.Is(err, ErrInlineInputMismatch) || declared == 0 {
					t.Fatalf("declared %d, check %v", declared, err)
				}
			case "not_declared":
				if declared != 0 {
					t.Fatalf("the stream declared %d bytes for the order type", declared)
				}
			default:
				t.Fatalf("unknown worker_input_check %q", tc.Check)
			}
		})
	}
}

func TestMediaInputBoundsAreWithinTheInlineCeiling(t *testing.T) {
	if RecommendedInlineMediaInputMaxBytes > MaxInlineInputBytes || RecommendedInlineMediaInputMaxBytes != 65536 {
		t.Fatal("the recommended media bound is 65536 and within the ceiling")
	}
	if InlineMediaInputCapabilityHeader == InlineInputCapabilityHeader {
		t.Fatal("text and media input are declared by different headers")
	}
}
