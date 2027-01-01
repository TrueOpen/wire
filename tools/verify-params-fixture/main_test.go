package main

import (
	"encoding/json"
	"strconv"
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
	charges := []string{"max_omission_penalties_per_order", "max_omission_compensations_per_order"}
	for i, name := range charges {
		message.Field = append(message.Field, protoimage.Field{Name: name, Number: 36 + i, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	}
	const vouchers = "output_voucher_schedule"
	message.Field = append(message.Field, protoimage.Field{Name: vouchers, Number: 38, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "task.v1", MessageType: []protoimage.Message{message}}}})
	for _, tc := range []struct {
		listed []string
		valid  bool
	}{
		{[]string{names[0], groupLead, vouchers}, true},
		{[]string{names[0], vouchers}, false},
		{[]string{names[0], schedule, groupLead, vouchers}, true},
		{[]string{names[0], groupLead, vouchers, schedule}, false},
		{[]string{names[0], charges[0], charges[1], groupLead, vouchers}, true},
		{[]string{names[0], charges[0]}, false},
		{[]string{names[0], charges[1]}, false},
		{[]string{names[0], charges[0], charges[1]}, true},
		{[]string{names[0], claims[0], claims[1], claims[2], charges[0], charges[1]}, true},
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
			if name == groupLead {
				got = append(got, fixtureField{Name: name, Type: "uint32", Value: json.RawMessage("38")})
				continue
			}
			got = append(got, fixtureField{Name: name, Type: "uint64", Value: json.RawMessage("1")})
		}
		var problems []string
		compare(index, ".task.v1.DispatchParamsV1", got, "dispatch", rootVersions{}, coverage{}, &problems)
		if (len(problems) == 0) != tc.valid {
			t.Errorf("%v: problems %v", tc.listed, problems)
		}
	}
}

// Every combination of the optional ranges has its own frame shape. Two ranges of
// one eight-byte field each do not.
func TestOptionalFramesHaveDistinctShapes(t *testing.T) {
	const typeName = ".task.v1.DispatchParamsV1"
	widths := map[int]string{24: "TYPE_UINT64", 25: "TYPE_UINT64", 31: "TYPE_UINT64", 32: "TYPE_MESSAGE", 33: "TYPE_UINT64", 34: "TYPE_UINT64", 35: "TYPE_UINT32", 36: "TYPE_UINT32", 37: "TYPE_UINT32", 38: "TYPE_MESSAGE"}
	message := protoimage.Message{Name: "DispatchParamsV1"}
	for number := 24; number <= 38; number++ {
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
		groups []frameGroup
		same   int
	}{
		{published, 0},
		{[]frameGroup{{fields: fieldRange(24, 25)}, {fields: fieldRange(31, 31)}, {fields: fieldRange(32, 32)}, {fields: fieldRange(33, 33)}, {fields: fieldRange(34, 35)}, {fields: fieldRange(36, 37)}, {lead: 38, fields: fieldRange(38, 38)}}, 24},
	} {
		framedWhenSet[typeName] = tc.groups
		var problems []string
		checkOptionalFrames(index, typeName, &problems)
		if len(problems) != tc.same {
			t.Errorf("%v: %d problems, want %d: %v", tc.groups, len(problems), tc.same, problems)
		}
	}
}

// A group with a lead is listed with it, whole, and at its place.
func TestLedGroupKeepsItsPlace(t *testing.T) {
	const typeName = ".task.v1.VerificationParamsV1"
	message := protoimage.Message{Name: "VerificationParamsV1"}
	for _, number := range []int{192, 209, 211, 238, 246, 247} {
		message.Field = append(message.Field, protoimage.Field{Name: "f" + strconv.Itoa(number), Number: number, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	}
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "task.v1", MessageType: []protoimage.Message{message}}}})
	published := framedWhenSet[typeName]
	t.Cleanup(func() { framedWhenSet[typeName] = published })
	framedWhenSet[typeName] = []frameGroup{{lead: 238, fields: fieldRange(238, 238)}, {lead: 209, fields: []int{209, 211}}, {lead: 246, fields: fieldRange(246, 247)}}
	for listed, valid := range map[string]bool{
		"f192": true,
		"f192 238 f238 209 f209 f211 246 f246 f247": true,
		"f192 209 f209 f211 246 f246 f247":          true,
		"f192 209 f209 f211 238 f238":               false,
		"f192 f246 f247":                            false,
		"f192 247 f246 f247":                        false,
		"f192 246 f246":                             false,
		"246 f246 f247 f192":                        false,
	} {
		var got []fixtureField
		for _, name := range strings.Fields(listed) {
			field := fixtureField{Name: name, Type: "uint64", Value: json.RawMessage("1")}
			if name[0] != 'f' {
				field = fixtureField{Name: groupLead, Type: "uint32", Value: json.RawMessage(name)}
			}
			got = append(got, field)
		}
		var problems []string
		roots := rootVersions{".task.v1.TaskParamsV1": {"schema_version": 3}}
		compare(index, typeName, got, "verification", roots, coverage{}, &problems)
		if (len(problems) == 0) != valid {
			t.Errorf("%s: problems %v", listed, problems)
		}
	}
	framedWhenSet[typeName] = framedWhenSet[typeName][:2]
	var problems []string
	checkOptionalFrames(index, typeName, &problems)
	if len(problems) != 2 {
		t.Errorf("fields 246 and 247 are in no group: %v", problems)
	}
}

// A field of a message the vectors reach is in one of them, whichever.
func TestEveryFieldIsInAVector(t *testing.T) {
	const typeName = ".task.v1.BatchParamsV1"
	message := protoimage.Message{Name: "BatchParamsV1"}
	for _, number := range []int{1, 5} {
		message.Field = append(message.Field, protoimage.Field{Name: "f" + strconv.Itoa(number), Number: number, Label: "LABEL_OPTIONAL", Type: "TYPE_UINT64"})
	}
	index := protoimage.NewIndex(&protoimage.Image{File: []protoimage.File{{Package: "task.v1", MessageType: []protoimage.Message{message}}}})
	listed := coverage{}
	for _, tc := range []struct {
		version uint64
		names   []string
		missing int
	}{
		{2, []string{"f1"}, 1},
		{3, []string{"f1", "f5"}, 0},
	} {
		var got []fixtureField
		for _, name := range tc.names {
			got = append(got, fixtureField{Name: name, Type: "uint64", Value: json.RawMessage("1")})
		}
		var problems []string
		compare(index, typeName, got, "batch", rootVersions{".task.v1.TaskParamsV1": {"schema_version": tc.version}}, listed, &problems)
		if len(problems) != 0 {
			t.Fatalf("schema version %d: %v", tc.version, problems)
		}
		checkCoverage(index, listed, &problems)
		if len(problems) != tc.missing {
			t.Errorf("after a body of schema version %d: %v, want %d missing", tc.version, problems, tc.missing)
		}
	}
}
