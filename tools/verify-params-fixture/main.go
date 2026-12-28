// Command verify-params-fixture checks that the published parameter
// commitment vectors encode every field of the parameter messages they claim
// to encode. A field added to a params message without a fixture entry would
// otherwise leave the published digest computed over a message that no longer
// exists, and every implementation that encodes the real message would
// disagree with it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TrueOpen/wire/tools/internal/protoimage"
)

type fixtureField struct {
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Value  json.RawMessage `json:"value"`
	Fields []fixtureField  `json:"fields"`
}

// versionedFrame is a params message whose canonical frame depends on a
// version field of the same body: a body at an older version frames only the
// fields that version had, so a historical parameter row keeps the commitment
// it was published with. Every version not listed frames every field.
type versionedFrame struct {
	// selector is the version field, read from the fixture frame itself.
	selector string
	// lastField maps a selector value to the highest field number it frames.
	lastField map[uint64]int
}

var versionedFrames = map[string]versionedFrame{
	// Schema version 1 predates isolated_session (14).
	".task.v1.TaskParamsV1": {selector: "schema_version", lastField: map[uint64]int{1: 13}},
	// Fee rule 2 predates routing_fee_bps (8) and model_revenue_bps (9); fee rule 3
	// predates the fee rule 5 fields (10-15).
	".task.v1.TaskFeeParamsV1": {selector: "fee_rule_version", lastField: map[uint64]int{2: 7, 3: 9}},
	// Schema versions 2 and 3 predate economics (18) and
	// max_end_block_step_failure_seconds (19).
	".hub.v1.HubParamsV2": {selector: "schema_version", lastField: map[uint64]int{2: 17, 3: 17}},
}

// nestedVersionedFrame is a params submessage whose canonical frame depends on
// a version field of the enclosing root body rather than on one of its own:
// the V1 protocol fields of the Task verification, cleanup and batch groups
// are framed only by a TaskParamsV1 body at schema_version 3 or higher, so
// every body published before them keeps its commitment.
type nestedVersionedFrame struct {
	// root is the enclosing message that carries the selector.
	root     string
	selector string
	// fromVersion is the first selector value that frames every field.
	fromVersion uint64
	// lastField is the highest field number an older body frames.
	lastField int
}

var nestedVersionedFrames = map[string]nestedVersionedFrame{
	".task.v1.VerificationParamsV1": {root: ".task.v1.TaskParamsV1", selector: "schema_version", fromVersion: 3, lastField: 43},
	".task.v1.TaskCleanupParamsV1":  {root: ".task.v1.TaskParamsV1", selector: "schema_version", fromVersion: 3, lastField: 7},
	".task.v1.BatchParamsV1":        {root: ".task.v1.TaskParamsV1", selector: "schema_version", fromVersion: 3, lastField: 4},
	// V1 protocol, C3: the Hub service fields 30-32 are framed only by a Hub
	// parameter body at schema_version 3 or higher.
	".hub.v1.ServiceParamsV1": {root: ".hub.v1.HubParamsV2", selector: "schema_version", fromVersion: 3, lastField: 29},
}

// framedWhenSet maps a params message to the inclusive ranges of field numbers
// that its canonical frame carries only when at least one field of the range is
// set. A fixture lists all fields of a range or none.
var framedWhenSet = map[string][][2]int{
	".task.v1.DispatchParamsV1":     {{24, 25}, {31, 31}, {32, 32}, {33, 35}},
	".task.v1.VerificationParamsV1": {{193, 198}},
	".task.v1.TaskFeeParamsV1":      {{16, 16}},
	".hub.v1.EconomicsParamsV1":     {{7, 7}},
}

// numberedWhenSet maps a params message to its optional groups whose fields the
// canonical frame carries behind the number of the group's first field, in the
// order of the frame. The number keeps the group apart from the others whatever
// the widths of its fields are. No fixture sets one of them.
var numberedWhenSet = map[string][][]int{
	".task.v1.VerificationParamsV1": {
		{199, 200, 214, 215},
		{230, 231},
		{232, 233, 234, 235, 236, 237},
		{238},
		{209, 211, 212, 213, 240, 241, 242, 243, 244},
	},
}

// rootVersions carries, for each enclosing root body on the path to a frame,
// the selector values read from that body.
type rootVersions map[string]map[string]uint64

func (r rootVersions) with(typeName string, got []fixtureField) rootVersions {
	values := map[string]uint64{}
	for _, field := range got {
		if field.Type == "frame" || len(field.Value) == 0 {
			continue
		}
		if value, err := strconv.ParseUint(string(field.Value), 10, 64); err == nil {
			values[field.Name] = value
		}
	}
	next := make(rootVersions, len(r)+1)
	for name, known := range r {
		next[name] = known
	}
	next[typeName] = values
	return next
}

type fixtureVector struct {
	Name         string         `json:"name"`
	ProtoMessage string         `json:"proto_message"`
	Fields       []fixtureField `json:"fields"`
}

func main() {
	imagePath := flag.String("image", "../build/image.json", "buf JSON descriptor image")
	fixturePath := flag.String("fixture", "../testdata/v1/shared/params_v1.json", "parameter commitment fixture")
	flag.Parse()

	count, err := verify(*imagePath, *fixturePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("verified %d parameter field(s) against the descriptor\n", count)
}

func verify(imagePath, fixturePath string) (int, error) {
	image, err := protoimage.Load(imagePath)
	if err != nil {
		return 0, err
	}
	index := protoimage.NewIndex(image)
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		return 0, err
	}
	var doc struct {
		Vectors []fixtureVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, fmt.Errorf("decode %s: %w", fixturePath, err)
	}
	if len(doc.Vectors) == 0 {
		return 0, fmt.Errorf("%s publishes no vectors", fixturePath)
	}
	var problems []string
	for typeName := range framedWhenSet {
		checkOptionalFrames(index, typeName, &problems)
	}
	for typeName := range numberedWhenSet {
		if _, done := framedWhenSet[typeName]; !done {
			checkOptionalFrames(index, typeName, &problems)
		}
	}
	count := 0
	for _, vector := range doc.Vectors {
		if vector.ProtoMessage == "" {
			problems = append(problems, fmt.Sprintf("%s: no proto_message", vector.Name))
			continue
		}
		var params *fixtureField
		for i := range vector.Fields {
			if vector.Fields[i].Name == "params" {
				params = &vector.Fields[i]
			}
		}
		if params == nil {
			problems = append(problems, fmt.Sprintf("%s: no params frame", vector.Name))
			continue
		}
		count += compare(index, "."+vector.ProtoMessage, params.Fields, vector.Name+".params", rootVersions{}, &problems)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return 0, fmt.Errorf("parameter fixture does not cover its messages:\n  %s", strings.Join(problems, "\n  "))
	}
	return count, nil
}

// checkOptionalFrames requires that no two choices of the groups a message frames
// only when set give frames of the same shape. A frame carries lengths and values
// but no field numbers, except the one a group of numberedWhenSet starts with, so
// two different bodies of one shape can have the same bytes, and with them the same
// params hash. A new optional field is covered as soon as it is listed in
// framedWhenSet or numberedWhenSet, which the fixture comparison requires.
func checkOptionalFrames(index *protoimage.Index, typeName string, problems *[]string) {
	message, ok := index.Message(typeName)
	if !ok {
		*problems = append(*problems, fmt.Sprintf("%s is missing from the descriptor", typeName))
		return
	}
	widths := map[int]string{}
	for _, field := range message.Field {
		widths[field.Number] = framedWidth(field)
	}
	type group struct {
		fields []int
		shape  []string
	}
	var groups []group
	for _, span := range framedWhenSet[typeName] {
		var g group
		for number := span[0]; number <= span[1]; number++ {
			if width, ok := widths[number]; ok {
				g.fields, g.shape = append(g.fields, number), append(g.shape, width)
			}
		}
		groups = append(groups, g)
	}
	for _, fields := range numberedWhenSet[typeName] {
		g := group{fields: fields, shape: []string{fmt.Sprintf("number %d", fields[0])}}
		for _, number := range fields {
			width, ok := widths[number]
			if !ok {
				*problems = append(*problems, fmt.Sprintf("%s: optional field %d is missing from the descriptor", strings.TrimPrefix(typeName, "."), number))
				return
			}
			g.shape = append(g.shape, width)
		}
		groups = append(groups, g)
	}
	var earlier []group
	for choice := 0; choice < 1<<len(groups); choice++ {
		var chosen group
		for i, g := range groups {
			if choice&(1<<i) != 0 {
				chosen.fields, chosen.shape = append(chosen.fields, g.fields...), append(chosen.shape, g.shape...)
			}
		}
		for _, other := range earlier {
			if sameShape(other.shape, chosen.shape) {
				*problems = append(*problems, fmt.Sprintf("%s: optional fields %v and %v have the same frame shape", strings.TrimPrefix(typeName, "."), other.fields, chosen.fields))
				break
			}
		}
		earlier = append(earlier, chosen)
	}
}

// sameShape reports whether two frames can have the same bytes. A group's number
// takes four bytes, which a four-byte value can have too.
func sameShape(a, b []string) bool {
	return slices.EqualFunc(a, b, func(x, y string) bool {
		return x == y || x == "4" && strings.HasPrefix(y, "number ") || y == "4" && strings.HasPrefix(x, "number ")
	})
}

// framedWidth names the bytes a field takes in a frame. Values of a variable
// length share one name: they may have the same bytes.
func framedWidth(field protoimage.Field) string {
	switch {
	case field.Label == "LABEL_REPEATED" || field.Type == "TYPE_MESSAGE":
		return "frame"
	case field.Type == "TYPE_UINT64":
		return "8"
	case field.Type == "TYPE_UINT32" || field.Type == "TYPE_ENUM":
		return "4"
	case field.Type == "TYPE_BOOL":
		return "1"
	default:
		return "bytes"
	}
}

// compare requires the fixture frame to list exactly the message's fields, by
// name, in ascending field-number order, and recurses into singular message
// fields. A repeated field is a frame that starts with element_count. A
// versioned frame lists only the fields its own version frames.
func compare(index *protoimage.Index, typeName string, got []fixtureField, where string, roots rootVersions, problems *[]string) int {
	message, ok := index.Message(typeName)
	if !ok {
		*problems = append(*problems, fmt.Sprintf("%s: %s is missing from the descriptor", where, typeName))
		return 0
	}
	fields := append([]protoimage.Field(nil), message.Field...)
	sort.Slice(fields, func(i, j int) bool { return fields[i].Number < fields[j].Number })
	if rule, ok := versionedFrames[typeName]; ok {
		last, err := rule.framedThrough(got)
		if err != nil {
			*problems = append(*problems, fmt.Sprintf("%s (%s): %v", where, strings.TrimPrefix(typeName, "."), err))
			return 0
		}
		if last > 0 {
			kept := fields[:0]
			for _, field := range fields {
				if field.Number <= last {
					kept = append(kept, field)
				}
			}
			fields = kept
		}
	}
	if rule, ok := nestedVersionedFrames[typeName]; ok {
		root, known := roots[rule.root]
		version, hasSelector := root[rule.selector]
		if !known || !hasSelector {
			*problems = append(*problems, fmt.Sprintf("%s (%s): enclosing %s carries no %s",
				where, strings.TrimPrefix(typeName, "."), strings.TrimPrefix(rule.root, "."), rule.selector))
			return 0
		}
		if version < rule.fromVersion {
			kept := fields[:0]
			for _, field := range fields {
				if field.Number <= rule.lastField {
					kept = append(kept, field)
				}
			}
			fields = kept
		}
	}
	for _, group := range framedWhenSet[typeName] {
		inGroup := func(field protoimage.Field) bool { return field.Number >= group[0] && field.Number <= group[1] }
		listed := slices.ContainsFunc(fields, func(field protoimage.Field) bool {
			return inGroup(field) && slices.ContainsFunc(got, func(have fixtureField) bool { return have.Name == field.Name })
		})
		if !listed {
			fields = slices.DeleteFunc(fields, inGroup)
		}
	}
	for _, group := range numberedWhenSet[typeName] {
		fields = slices.DeleteFunc(fields, func(field protoimage.Field) bool { return slices.Contains(group, field.Number) })
	}
	roots = roots.with(typeName, got)
	want := make([]string, len(fields))
	for i, field := range fields {
		want[i] = field.Name
	}
	have := make([]string, len(got))
	for i, field := range got {
		have[i] = field.Name
	}
	if strings.Join(want, ",") != strings.Join(have, ",") {
		*problems = append(*problems, fmt.Sprintf("%s (%s): fixture fields [%s], descriptor fields [%s]",
			where, strings.TrimPrefix(typeName, "."), strings.Join(have, ","), strings.Join(want, ",")))
		return 0
	}
	count := 0
	for i, field := range fields {
		path := where + "." + field.Name
		switch {
		case field.Repeated():
			if got[i].Type != "frame" || len(got[i].Fields) == 0 || got[i].Fields[0].Name != "element_count" {
				*problems = append(*problems, fmt.Sprintf("%s: repeated field is not a frame led by element_count", path))
			}
			count++
		case field.Type == protoimage.TypeMessage:
			if got[i].Type != "frame" {
				*problems = append(*problems, fmt.Sprintf("%s: message field is not a frame", path))
				continue
			}
			count += compare(index, field.TypeName, got[i].Fields, path, roots, problems)
		default:
			count++
		}
	}
	return count
}

// framedThrough returns the highest field number the frame's own version
// frames, or 0 when that version frames every field.
func (rule versionedFrame) framedThrough(got []fixtureField) (int, error) {
	for _, field := range got {
		if field.Name != rule.selector {
			continue
		}
		version, err := strconv.ParseUint(string(field.Value), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%s is not an unsigned integer", rule.selector)
		}
		return rule.lastField[version], nil
	}
	return 0, fmt.Errorf("frame has no %s", rule.selector)
}
