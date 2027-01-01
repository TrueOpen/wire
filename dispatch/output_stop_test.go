package dispatch

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOutputStopVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "output_stop_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Header   string `json:"capability_header"`
		Value    string `json:"capability_value"`
		MaxBytes int    `json:"max_voucher_bytes"`
		Vouchers []struct {
			Name    string `json:"name"`
			Voucher string `json:"voucher_protobuf_hex"`
			Bytes   int    `json:"voucher_bytes"`
			Frame   string `json:"frame_hex"`
			Stop    bool   `json:"output_stop"`
			Digest  string `json:"voucher_digest_hex"`
		} `json:"vouchers"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Header != OutputStopCapabilityHeader || fixture.Value != OutputStopCapabilityValue || fixture.MaxBytes != MaxOutputStopBytes {
		t.Fatal("the fixture and the constants differ")
	}
	stops, others := 0, 0
	for _, row := range fixture.Vouchers {
		t.Run(row.Name, func(t *testing.T) {
			voucher := hexBytes(t, row.Voucher)
			if len(voucher) != row.Bytes {
				t.Fatalf("voucher is %d bytes, the vector says %d", len(voucher), row.Bytes)
			}
			// Every frame decodes: what the voucher says is for the Cortex to
			// judge, and no reason to end the stream.
			frame := hexBytes(t, row.Frame)
			fields, err := decode("nexus.v1.DispatchStreamFrameV1", frame, 0)
			if err != nil {
				t.Fatal(err)
			}
			if string(fields[26][0].bytes) != string(voucher) {
				t.Fatal("the frame does not carry the voucher")
			}
			stop, err := ParseOutputStop(voucher)
			if !row.Stop {
				others++
				if !errors.Is(err, ErrOutputStop) {
					t.Fatalf("no output stop, and it parses: %v", err)
				}
				return
			}
			stops++
			if err != nil {
				t.Fatal(err)
			}
			digest := stop.Voucher.Digest()
			if !stop.Voucher.Final || len(stop.UserSignature) != 65 || hex.EncodeToString(digest[:]) != row.Digest {
				t.Fatalf("parsed %+v, digest %x", stop.Voucher, digest)
			}
		})
	}
	if stops < 3 || others < 5 {
		t.Fatalf("%d output stops and %d others", stops, others)
	}
	if _, err := SigningDigest("task.v1.OutputVoucherV1", hexBytes(t, fixture.Vouchers[0].Voucher)); err == nil {
		t.Fatal("the voucher has no H_FIELDS signing projection here: its digest is OutputVoucher.Digest")
	}
	// A frame without a cursor and a voucher with an unknown field fail decode.
	good := hexBytes(t, fixture.Vouchers[0].Voucher)
	nonce := pbBytesField(1, make([]byte, StreamNonceSize))
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", append(append([]byte(nil), nonce...), pbBytesField(26, good)...)); !errors.Is(err, ErrDecode) {
		t.Fatalf("an output stop needs a cursor: %v", err)
	}
	// What ParseOutputStop returns does not share memory with its input.
	reused := append([]byte(nil), good...)
	kept, err := ParseOutputStop(reused)
	if err != nil {
		t.Fatal(err)
	}
	signature := append([]byte(nil), kept.UserSignature...)
	for i := range reused {
		reused[i] = 0
	}
	if string(kept.UserSignature) != string(signature) {
		t.Fatal("the parsed signature changed with the caller's buffer")
	}
	unknown := append(append([]byte(nil), good...), pbVarintField(12, 1)...)
	if _, err := ParseOutputStop(unknown); !errors.Is(err, ErrOutputStop) {
		t.Fatalf("a voucher with an unknown field is an output stop: %v", err)
	}
	withCursor := append(append([]byte(nil), nonce...), pbVarintField(2, 1)...)
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", append(withCursor, pbBytesField(26, unknown)...)); !errors.Is(err, ErrDecode) {
		t.Fatalf("an unknown field decodes: %v", err)
	}
}
