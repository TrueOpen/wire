package dispatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSessionNoticeVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "dispatch_session_notice_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Header     string `json:"capability_header"`
		Value      string `json:"capability_value"`
		MaxEntries int    `json:"max_entries"`
		SessionA   struct {
			ID string `json:"session_id_hex"`
		} `json:"session_a"`
		SessionB struct {
			ID string `json:"session_id_hex"`
		} `json:"session_b"`
		Frames []struct {
			Name  string `json:"name"`
			Frame string `json:"frame_hex"`
			Bytes int    `json:"frame_bytes"`
			Valid bool   `json:"valid"`
		} `json:"frames"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Header != SessionNoticeCapabilityHeader || fixture.Value != SessionNoticeCapabilityValue || fixture.MaxEntries != MaxSessionNoticeEntries {
		t.Fatal("the fixture and the constants differ")
	}
	valid, invalid := 0, 0
	for _, row := range fixture.Frames {
		t.Run(row.Name, func(t *testing.T) {
			frame := hexBytes(t, row.Frame)
			if len(frame) != row.Bytes {
				t.Fatalf("frame is %d bytes, the vector says %d", len(frame), row.Bytes)
			}
			err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", frame)
			if row.Valid {
				valid++
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			invalid++
			if !errors.Is(err, ErrDecode) {
				t.Fatalf("an invalid frame decodes: %v", err)
			}
		})
	}
	if valid < 3 || invalid < 6 {
		t.Fatalf("%d valid and %d invalid frames", valid, invalid)
	}

	// The frame of two sessions, built here from the two ids.
	a, b := hexBytes(t, fixture.SessionA.ID), hexBytes(t, fixture.SessionB.ID)
	notice := append(pbBytesField(1, a), pbBytesField(1, b)...)
	frame := append(pbBytesField(1, bytes.Repeat([]byte{0x11}, StreamNonceSize)), pbVarintField(2, 7)...)
	frame = append(frame, pbBytesField(25, notice)...)
	if !bytes.Equal(frame, hexBytes(t, fixture.Frames[0].Frame)) {
		t.Fatalf("two_sessions is not the frame of session_a and session_b: %x", frame)
	}
	if _, err := SigningDigest("nexus.v1.DispatchSessionNoticeV1", notice); err == nil {
		t.Fatal("a session notice has no signing domain")
	}
}

func TestValidateSessionNoticeIDs(t *testing.T) {
	id := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	var most [][]byte
	for i := 0; i < MaxSessionNoticeEntries; i++ {
		most = append(most, id(byte(i)))
	}
	for name, ids := range map[string][][]byte{"none": nil, "one": {id(9)}, "ascending": {id(1), id(2), id(3)}, "most": most} {
		if err := ValidateSessionNoticeIDs(ids); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, ids := range map[string][][]byte{
		"descending": {id(2), id(1)},
		"twice":      {id(1), id(1)},
		"short":      {id(1)[:31]},
		"long":       {append(id(1), 0)},
		"empty id":   {nil},
		"too many":   append(append([][]byte{}, most...), id(0xff)),
	} {
		if err := ValidateSessionNoticeIDs(ids); !errors.Is(err, ErrSessionNotice) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
