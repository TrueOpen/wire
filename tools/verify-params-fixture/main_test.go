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
		{name: "fee_rule_3_frames_every_field", frame: []fixtureField{{Name: "fee_rule_version", Value: json.RawMessage("3")}}, want: 0},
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
}
