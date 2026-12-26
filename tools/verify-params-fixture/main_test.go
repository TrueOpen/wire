package main

import (
	"encoding/json"
	"testing"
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
