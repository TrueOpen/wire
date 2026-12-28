package main

import (
	"encoding/json"
	"fmt"
	"strings"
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
		compare(index, ".task.v1.DispatchParamsV1", got, "dispatch", rootVersions{}, coverage{}, &problems)
		if (len(problems) == 0) != tc.valid {
			t.Errorf("%v: problems %v", tc.listed, problems)
		}
	}
}

// paramsIndex describes one message with the given field types. A name starting
// with "repeated " makes the field repeated.
func paramsIndex(typeName string, types map[int]string) *protoimage.Index {
	pkg, name := typeName[1:strings.LastIndex(typeName, ".")], typeName[strings.LastIndex(typeName, ".")+1:]
	message := protoimage.Message{Name: name}
	for number, kind := range types {
		label := "LABEL_OPTIONAL"
		if element, repeated := strings.CutPrefix(kind, "repeated "); repeated {
			label, kind = "LABEL_REPEATED", element
		}
		message.Field = append(message.Field, protoimage.Field{Name: fmt.Sprintf("field_%d", number), Number: number, Label: label, Type: kind})
	}
	return protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: pkg, MessageType: []protoimage.Message{message}}}})
}

func withGroups(t *testing.T, typeName string, groups []optionalGroup) {
	published := framedWhenSet[typeName]
	t.Cleanup(func() { framedWhenSet[typeName] = published })
	framedWhenSet[typeName] = groups
}

// No two choices of the optional groups can have the same frame. Without a tag,
// two groups of one eight-byte field each can, and so can a tag and a value.
func TestOptionalGroupsNeverShareAFrame(t *testing.T) {
	const dispatch, verification = ".task.v1.DispatchParamsV1", ".task.v1.VerificationParamsV1"
	dispatchTypes := map[int]string{24: "TYPE_UINT64", 25: "TYPE_UINT64", 31: "TYPE_UINT64", 32: "repeated TYPE_MESSAGE", 33: "TYPE_UINT64", 34: "TYPE_UINT64", 35: "TYPE_UINT32"}
	pair := map[int]string{230: "TYPE_UINT32", 238: "TYPE_UINT32", 239: "TYPE_UINT32"}
	one := func(number int, tag uint32) optionalGroup {
		return optionalGroup{numbers: [][2]int{{number, number}}, tag: tag}
	}
	for name, tc := range map[string]struct {
		typeName string
		types    map[int]string
		groups   []optionalGroup
		same     int
	}{
		"published": {dispatch, dispatchTypes, framedWhenSet[dispatch], 0},
		"33 on its own": {dispatch, dispatchTypes, []optionalGroup{
			{numbers: [][2]int{{24, 25}}}, one(31, 0), one(32, 0), one(33, 0), {numbers: [][2]int{{34, 35}}},
		}, 6},
		"tagged":                 {verification, pair, []optionalGroup{one(230, 230), one(238, 238)}, 0},
		"untagged":               {verification, pair, []optionalGroup{one(230, 0), one(238, 0)}, 1},
		"a value can be the tag": {verification, pair, []optionalGroup{{numbers: [][2]int{{238, 239}}}, one(230, 230)}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			withGroups(t, tc.typeName, tc.groups)
			var problems []string
			checkOptionalFrames(paramsIndex(tc.typeName, tc.types), tc.typeName, &problems)
			if len(problems) != tc.same {
				t.Errorf("%d problems, want %d: %v", len(problems), tc.same, problems)
			}
		})
	}
}

// A tagged group is listed with its tag, after all groups framed before it,
// whatever its field numbers.
func TestTaggedGroupsAreListedInFramingOrder(t *testing.T) {
	const typeName = ".task.v1.DispatchParamsV1"
	withGroups(t, typeName, []optionalGroup{{numbers: [][2]int{{30, 30}}, tag: 30}, {numbers: [][2]int{{20, 20}, {40, 40}}, tag: 20}})
	index := paramsIndex(typeName, map[int]string{1: "TYPE_UINT64", 20: "TYPE_UINT64", 30: "TYPE_UINT64", 40: "TYPE_UINT64"})
	for _, tc := range []struct {
		listed []string
		valid  bool
	}{
		{[]string{"field_1"}, true},
		{[]string{"field_1", groupTagName, "field_30", groupTagName, "field_20", "field_40"}, true},
		{[]string{"field_1", groupTagName, "field_20", "field_40"}, true},
		{[]string{"field_1", groupTagName, "field_20", "field_40", groupTagName, "field_30"}, false},
		{[]string{"field_1", "field_20", "field_40"}, false},
		{[]string{"field_1", groupTagName, "field_20"}, false},
	} {
		var got []fixtureField
		for _, name := range tc.listed {
			got = append(got, fixtureField{Name: name, Type: "uint64", Value: json.RawMessage("1")})
		}
		var problems []string
		compare(index, typeName, got, "dispatch", rootVersions{}, coverage{}, &problems)
		if (len(problems) == 0) != tc.valid {
			t.Errorf("%v: problems %v", tc.listed, problems)
		}
	}
}

// A field that no vector lists fails, and so does a group that names a field that
// does not exist or that is in another group.
func TestCoverageNamesMissingFields(t *testing.T) {
	const typeName = ".task.v1.BatchParamsV1"
	published := framedWhenSet
	t.Cleanup(func() { framedWhenSet = published })
	index := paramsIndex(typeName, map[int]string{1: "TYPE_UINT64", 5: "TYPE_UINT64", 6: "TYPE_UINT64"})
	for name, tc := range map[string]struct {
		listed map[int]bool
		groups []optionalGroup
		want   string
	}{
		"complete":      {map[int]bool{1: true, 5: true, 6: true}, []optionalGroup{{numbers: [][2]int{{5, 6}}}}, ""},
		"not listed":    {map[int]bool{1: true, 5: true}, []optionalGroup{{numbers: [][2]int{{5, 6}}}}, "field 6 (field_6) is in no vector"},
		"in two groups": {map[int]bool{1: true, 5: true, 6: true}, []optionalGroup{{numbers: [][2]int{{5, 6}}}, {numbers: [][2]int{{6, 6}}}}, "field 6 is in more than one"},
		"unknown field": {map[int]bool{1: true, 5: true, 6: true}, []optionalGroup{{numbers: [][2]int{{6, 7}}}}, "names a field that does not exist"},
	} {
		t.Run(name, func(t *testing.T) {
			framedWhenSet = map[string][]optionalGroup{typeName: tc.groups}
			var problems []string
			checkCoverage(index, coverage{typeName: tc.listed}, &problems)
			if tc.want == "" && len(problems) != 0 || tc.want != "" && (len(problems) != 1 || !strings.Contains(problems[0], tc.want)) {
				t.Errorf("problems %v, want %q", problems, tc.want)
			}
		})
	}
}
