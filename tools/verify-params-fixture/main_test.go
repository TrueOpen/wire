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
	message := protoimage.Message{Name: "DispatchParamsV1"}
	for i, name := range names {
		message.Field = append(message.Field, protoimage.Field{Name: name, Number: 23 + i, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	}
	message.Field = append(message.Field, protoimage.Field{Name: height, Number: 31, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "task.v1", MessageType: []protoimage.Message{message}}}})
	for _, tc := range []struct {
		listed []string
		valid  bool
	}{
		{names[:1], true},
		{names, true},
		{names[:2], false},
		{[]string{names[0], names[2]}, false},
		{[]string{names[0], height}, true},
		{[]string{names[0], names[1], names[2], height}, true},
		{[]string{names[0], names[1], height}, false},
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

func TestOptionalHubFieldIsFramedWithItsNumber(t *testing.T) {
	message := protoimage.Message{Name: "HubParamsV2", Field: []protoimage.Field{
		{Name: "schema_version", Number: 1, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT32"},
		{Name: "worker_limit_history_start_height", Number: 20, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"},
	}}
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "hub.v1", MessageType: []protoimage.Message{message}}}})
	pair := func(number, value string) *fixtureField {
		return &fixtureField{Name: "worker_limit_history_start_height", Type: "frame", Fields: []fixtureField{
			{Name: "field_number", Type: "uint32", Value: json.RawMessage(number)},
			{Name: "value", Type: "uint64", Value: json.RawMessage(value)},
		}}
	}
	for _, tc := range []struct {
		name    string
		version string
		field   *fixtureField
		valid   bool
	}{
		{"unset", "4", nil, true},
		{"set", "4", pair("20", "7"), true},
		{"another_number", "4", pair("21", "7"), false},
		{"zero", "4", pair("20", "0"), false},
		{"bare_value", "4", &fixtureField{Name: "worker_limit_history_start_height", Type: "uint64", Value: json.RawMessage("7")}, false},
		{"schema_3", "3", pair("20", "7"), false},
	} {
		got := []fixtureField{{Name: "schema_version", Type: "uint32", Value: json.RawMessage(tc.version)}}
		if tc.field != nil {
			got = append(got, *tc.field)
		}
		var problems []string
		compare(index, ".hub.v1.HubParamsV2", got, "hub", rootVersions{}, &problems)
		if (len(problems) == 0) != tc.valid {
			t.Errorf("%s: problems %v", tc.name, problems)
		}
	}
}
