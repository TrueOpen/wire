package main

import (
	"encoding/json"
	"testing"

	"github.com/TrueOpen/wire/tools/internal/protoimage"
)

func TestVersionedFrameFramedThrough(t *testing.T) {
	rule := versionedFrames[".task.v1.TaskFeeParamsV1"]
	cases := []struct {
		name    string
		frame   []fixtureField
		want    int
		wantErr bool
	}{
		{name: "fee_rule_2_frames_fields_1_to_7", frame: []fixtureField{{Name: "fee_rule_version", Value: json.RawMessage("2")}}, want: 7},
		{name: "fee_rule_3_frames_fields_1_to_9", frame: []fixtureField{{Name: "fee_rule_version", Value: json.RawMessage("3")}}, want: 9},
		{name: "fee_rule_5_frames_every_field", frame: []fixtureField{{Name: "fee_rule_version", Value: json.RawMessage("5")}}, want: 0},
		{name: "missing_selector", frame: []fixtureField{{Name: "maintenance_rate_bps", Value: json.RawMessage("0")}}, wantErr: true},
		{name: "non_integer_selector", frame: []fixtureField{{Name: "fee_rule_version", Value: json.RawMessage(`"2"`)}}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rule.framedThrough(tc.frame)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %d", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("framed through %d, want %d", got, tc.want)
			}
		})
	}

	hubRule := versionedFrames[".hub.v1.HubParamsV2"]
	for version, want := range map[string]int{"2": 17, "3": 17, "4": 0} {
		got, err := hubRule.framedThrough([]fixtureField{{Name: "schema_version", Value: json.RawMessage(version)}})
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("hub schema %s framed through %d, want %d", version, got, want)
		}
	}

	taskRule := versionedFrames[".task.v1.TaskParamsV1"]
	taskCases := []struct {
		name  string
		frame []fixtureField
		want  int
	}{
		{name: "schema_v1_frames_fields_1_to_13", frame: []fixtureField{{Name: "schema_version", Value: json.RawMessage("1")}}, want: 13},
		{name: "schema_v2_frames_every_field", frame: []fixtureField{{Name: "schema_version", Value: json.RawMessage("2")}}, want: 0},
	}
	for _, tc := range taskCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := taskRule.framedThrough(tc.frame)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("framed through %d, want %d", got, tc.want)
			}
		})
	}
}

func TestGroupIsFramedOnlyWhenSet(t *testing.T) {
	names := []string{"earlier", "accept_expiry_blocks", "worker_record_window_blocks"}
	const height = "full_walk_height"
	const schedule = "input_attestation_schedule"
	message := protoimage.Message{Name: "DispatchParamsV1"}
	for i, name := range names {
		message.Field = append(message.Field, protoimage.Field{Name: name, Number: 23 + i, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	}
	message.Field = append(message.Field, protoimage.Field{Name: height, Number: 31, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	message.Field = append(message.Field, protoimage.Field{Name: schedule, Number: 32, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	claims := []string{"unbonding_claim_exclusion_height", "worker_claim_window_blocks", "max_worker_claims_per_window"}
	for i, name := range claims {
		message.Field = append(message.Field, protoimage.Field{Name: name, Number: 33 + i, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	}
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "task.v1", MessageType: []protoimage.Message{message}}}})
	for _, tc := range []struct {
		listed []string
		valid  bool
	}{
		{[]string{names[0], claims[0]}, false},
		{[]string{names[0], claims[1], claims[2]}, false},
		{[]string{names[0], claims[0], claims[1], claims[2]}, true},
		{[]string{names[0], claims[1]}, false},
		{[]string{names[0], claims[2]}, false},
		{names[:1], true},
		{names, true},
		{names[:2], false},
		{[]string{names[0], names[2]}, false},
		{[]string{names[0], height}, true},
		{[]string{names[0], names[1], names[2], height}, true},
		{[]string{names[0], names[1], height}, false},
		{[]string{names[0], schedule}, true},
		{[]string{names[0], names[1], names[2], schedule}, true},
		{[]string{names[0], names[1], schedule}, false},
		{[]string{names[0], height, schedule}, true},
	} {
		var got []fixtureField
		for _, name := range tc.listed {
			got = append(got, fixtureField{Name: name, Type: "uint64", Value: json.RawMessage("1")})
		}
		var problems []string
		compare(index, ".task.v1.DispatchParamsV1", got, "dispatch", rootVersions{}, &problems)
		if (len(problems) == 0) != tc.valid {
			t.Errorf("%v: problems %v", tc.listed, problems)
		}
	}
}

// Every combination of the optional ranges has its own frame shape. Two ranges of
// one eight-byte field each do not.
func TestOptionalFramesHaveDistinctShapes(t *testing.T) {
	const typeName = ".task.v1.DispatchParamsV1"
	widths := map[int]string{24: "TYPE_UINT64", 25: "TYPE_UINT64", 31: "TYPE_UINT64", 32: "TYPE_MESSAGE", 33: "TYPE_UINT64", 34: "TYPE_UINT64", 35: "TYPE_UINT32"}
	message := protoimage.Message{Name: "DispatchParamsV1"}
	for number := 24; number <= 35; number++ {
		if kind, ok := widths[number]; ok {
			label := "LABEL_OPTIONAL"
			if kind == "TYPE_MESSAGE" {
				label = "LABEL_REPEATED"
			}
			message.Field = append(message.Field, protoimage.Field{Name: "field", Number: number, Label: label, Type: kind})
		}
	}
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "task.v1", MessageType: []protoimage.Message{message}}}})
	published := framedWhenSet[typeName]
	t.Cleanup(func() { framedWhenSet[typeName] = published })
	for _, tc := range []struct {
		groups [][2]int
		same   int
	}{
		{published, 0},
		{[][2]int{{24, 25}, {31, 31}, {32, 32}, {33, 33}, {34, 35}}, 6},
	} {
		framedWhenSet[typeName] = tc.groups
		var problems []string
		checkOptionalFrames(index, typeName, &problems)
		if len(problems) != tc.same {
			t.Errorf("%v: %d problems, want %d: %v", tc.groups, len(problems), tc.same, problems)
		}
	}
}

// Two groups of the same widths stay apart when each starts with its own number,
// and do not when a group without one can have the same bytes.
func TestNumberedGroupsHaveDistinctShapes(t *testing.T) {
	const typeName = ".task.v1.VerificationParamsV1"
	message := protoimage.Message{Name: "VerificationParamsV1"}
	for number := 1; number <= 6; number++ {
		message.Field = append(message.Field, protoimage.Field{Name: "field", Number: number, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT32"})
	}
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "task.v1", MessageType: []protoimage.Message{message}}}})
	spans, numbered := framedWhenSet[typeName], numberedWhenSet[typeName]
	t.Cleanup(func() { framedWhenSet[typeName], numberedWhenSet[typeName] = spans, numbered })
	for _, tc := range []struct {
		spans    [][2]int
		numbered [][]int
		same     int
	}{
		{nil, [][]int{{1, 3}, {2, 4}}, 0},
		{[][2]int{{1, 1}, {2, 2}}, nil, 1},
		{[][2]int{{1, 3}}, [][]int{{4, 5}}, 1},
		{nil, [][]int{{1, 7}}, 1},
	} {
		framedWhenSet[typeName], numberedWhenSet[typeName] = tc.spans, tc.numbered
		var problems []string
		checkOptionalFrames(index, typeName, &problems)
		if len(problems) != tc.same {
			t.Errorf("%v %v: %d problems, want %d: %v", tc.spans, tc.numbered, len(problems), tc.same, problems)
		}
	}
}
