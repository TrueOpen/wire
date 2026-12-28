package dispatch

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func vectorsByName(t *testing.T) map[string]publishedVector {
	t.Helper()
	rows := map[string]publishedVector{}
	for _, row := range published(t) {
		rows[row.Name] = row
	}
	return rows
}

func TestInputAttestationFieldsEnterTheProjectionOnlyWhenSet(t *testing.T) {
	rows := vectorsByName(t)
	acceptHeight, held := FieldFrame(Uint64(1200)), FieldFrame([]byte{1})
	for _, tc := range []struct {
		name, base string
		tail       []byte
	}{
		{"task_v1_dispatchacceptv1_with_input_held", "task_v1_dispatchacceptv1", held},
		{"task_v1_dispatchacceptv1_with_accept_height_and_input_held", "task_v1_dispatchacceptv1", append(bytes.Clone(acceptHeight), held...)},
		{"task_v1_dispatchticketv1_with_issue_height", "task_v1_dispatchticketv1", FieldFrame(Uint64(1190), Uint64(1_900_000_000_500))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row, ok := rows[tc.name]
			base, baseOK := rows[tc.base]
			if !ok || !baseOK {
				t.Fatal("vector is missing")
			}
			raw := hexBytes(t, row.Protobuf)
			preimage, err := SigningPreimage(row.MessageName, raw)
			if err != nil || hex.EncodeToString(preimage) != row.Preimage {
				t.Fatalf("preimage %x, %v", preimage, err)
			}
			if !bytes.Equal(preimage, append(hexBytes(t, base.Preimage), tc.tail...)) {
				t.Fatal("the new fields must be the last frames and the only difference")
			}
			digest, err := SigningDigest(row.MessageName, raw)
			if err != nil || hex.EncodeToString(digest[:]) != row.Digest {
				t.Fatalf("digest %x, %v", digest, err)
			}
			if err := VerifyDigestSignature(hexBytes(t, row.PublicKey), digest[:], hexBytes(t, row.Signature)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInputAttestationEncodingsAreUnique(t *testing.T) {
	rows := vectorsByName(t)
	tag := func(field uint32, value ...byte) []byte {
		out := []byte{byte(field<<3) & 0x7f, 0}[:1]
		if field >= 16 {
			out = []byte{byte(field<<3)&0x7f | 0x80, byte(field >> 4)}
		}
		return append(out, value...)
	}
	accept, ticket := rows["task_v1_dispatchacceptv1"], rows["task_v1_dispatchticketv1"]
	for _, tc := range []struct {
		name string
		base publishedVector
		tail []byte
		ok   bool
	}{
		{"input_held", accept, tag(10, 1), true},
		{"input_held encoded false", accept, tag(10, 0), false},
		{"input_held above one", accept, tag(10, 2), false},
		{"input_held twice", accept, append(tag(10, 1), tag(10, 1)...), false},
		{"both ticket fields", ticket, append(tag(28, 5), tag(29, 6)...), true},
		{"issue_height alone", ticket, tag(28, 5), false},
		{"answer_by_ms alone", ticket, tag(29, 5), false},
		{"issue_height encoded zero", ticket, append(tag(28, 0), tag(29, 6)...), false},
		{"answer_by_ms encoded zero", ticket, append(tag(28, 5), tag(29, 0)...), false},
	} {
		raw := append(hexBytes(t, tc.base.Protobuf), tc.tail...)
		if _, err := SigningDigest(tc.base.MessageName, raw); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrDecode) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestInputPendingNamesOneTicket(t *testing.T) {
	const message = "nexus.v1.DispatchInputPendingV1"
	hash := func(field byte, size int) []byte {
		return append([]byte{field<<3 | 2, byte(size)}, bytes.Repeat([]byte{7}, size)...)
	}
	full := append(hash(1, 32), hash(2, 32)...)
	if err := ValidateMessage(message, full); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{nil, hash(1, 32), hash(2, 32), append(hash(1, 31), hash(2, 32)...), append(bytes.Clone(full), hash(3, 32)...)} {
		if err := ValidateMessage(message, raw); !errors.Is(err, ErrDecode) {
			t.Errorf("%x: %v", raw, err)
		}
	}
	if _, err := SigningDigest(message, full); err == nil {
		t.Error("the message has no signing domain")
	}
	frame := func(cursor byte) []byte {
		out := append([]byte{1<<3 | 2, 32}, bytes.Repeat([]byte{9}, 32)...)
		if cursor != 0 {
			out = append(out, 2<<3, cursor)
		}
		// Field 24, length-delimited: the tag is two bytes.
		return append(append(out, 0xc2, 0x01, byte(len(full))), full...)
	}
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", frame(3)); err != nil {
		t.Errorf("stream frame: %v", err)
	}
	if err := ValidateMessage("nexus.v1.DispatchStreamFrameV1", frame(0)); !errors.Is(err, ErrDecode) {
		t.Errorf("a business frame needs a cursor: %v", err)
	}
}

func TestInputAttestationRowSelection(t *testing.T) {
	rows := []InputAttestationRow{
		{EffectiveHeight: 100, Mode: InputAttestationOptional, AttestedRecordLagBlocks: 200, DispatchWalkMaxBlocks: 200},
		{EffectiveHeight: 200, Mode: InputAttestationOptional, MaxUnwitnessedSkips: 2, AttestedRecordLagBlocks: 150},
		{EffectiveHeight: 300},
	}
	for _, tc := range []struct {
		earliest, bound uint64
		want            InputAttestationRow
	}{
		{0, 0, InputAttestationRow{}},
		{99, 1, InputAttestationRow{}},
		{100, 1, rows[0]},
		{1, 100, rows[0]},
		{199, 199, rows[0]},
		{150, 200, rows[1]},
		{200, 150, rows[1]},
		{299, 1, rows[1]},
		{300, 1, rows[2]},
		{1 << 62, 1, rows[2]},
	} {
		if got := InputAttestationRowAt(rows, InputAttestationRuleHeight(tc.earliest, tc.bound)); got != tc.want {
			t.Errorf("%d/%d: %+v", tc.earliest, tc.bound, got)
		}
	}
	if got := InputAttestationRowAt(nil, 5); got != (InputAttestationRow{}) {
		t.Errorf("no rows: %+v", got)
	}
}
