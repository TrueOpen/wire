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

// optionalGroup is a set of fields that a canonical frame carries together, and
// only when at least one of them is set.
type optionalGroup struct {
	// numbers are inclusive ranges of field numbers, in the order they are framed.
	numbers [][2]int
	// tag, when it is not zero, is the uint32 framed ahead of the fields: the number
	// of the group's first field. A frame carries no other field numbers.
	tag uint32
}

func (g optionalGroup) contains(number int) bool { return inRanges(g.numbers, number) }

func inRanges(ranges [][2]int, number int) bool {
	return slices.ContainsFunc(ranges, func(r [2]int) bool { return number >= r[0] && number <= r[1] })
}

// framedWhenSet lists the optional groups of each params message in the order they
// are framed, after all other fields. A fixture lists all fields of a group or none.
var framedWhenSet = map[string][]optionalGroup{
	".task.v1.DispatchParamsV1": {
		{numbers: [][2]int{{24, 25}}}, {numbers: [][2]int{{31, 31}}}, {numbers: [][2]int{{32, 32}}}, {numbers: [][2]int{{33, 35}}},
	},
	".task.v1.VerificationParamsV1": {
		{numbers: [][2]int{{193, 198}}},
		{numbers: [][2]int{{199, 200}, {214, 215}}, tag: 199},
		{numbers: [][2]int{{230, 231}}, tag: 230},
		{numbers: [][2]int{{232, 237}}, tag: 232},
		{numbers: [][2]int{{238, 238}}, tag: 238},
		{numbers: [][2]int{{209, 209}, {211, 213}, {240, 243}}, tag: 209},
		{numbers: [][2]int{{244, 244}}, tag: 244},
	},
	".task.v1.TaskFeeParamsV1":  {{numbers: [][2]int{{16, 16}}}},
	".hub.v1.EconomicsParamsV1": {{numbers: [][2]int{{7, 7}}}},
}

// framedWithoutVector lists the fields that a body always frames from some version
// on, while no published vector has that version. Every other field is listed by a
// vector or belongs to an optional group; checkCoverage fails for a field that is
// none of the three, so a new field cannot be left out unnoticed.
var framedWithoutVector = map[string][][2]int{
	".task.v1.VerificationParamsV1": {{44, 107}, {126, 127}, {150, 152}, {170, 171}, {190, 192}},
	".task.v1.TaskCleanupParamsV1":  {{8, 12}},
	".task.v1.BatchParamsV1":        {{5, 6}},
}

// groupTagName is the name a fixture gives the tag of an optional group.
const groupTagName = "group_field_number"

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
	covered := coverage{}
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
		count += compare(index, "."+vector.ProtoMessage, params.Fields, vector.Name+".params", rootVersions{}, covered, &problems)
	}
	checkCoverage(index, covered, &problems)
	if len(problems) > 0 {
		sort.Strings(problems)
		return 0, fmt.Errorf("parameter fixture does not cover its messages:\n  %s", strings.Join(problems, "\n  "))
	}
	return count, nil
}

// coverage records, for each params message the vectors reach, the field numbers
// they list.
type coverage map[string]map[int]bool

// checkCoverage requires that every field of every message the vectors reach is
// listed by a vector, belongs to an optional group, or is declared in
// framedWithoutVector. The tables name only fields that exist, each of them once.
func checkCoverage(index *protoimage.Index, covered coverage, problems *[]string) {
	for typeName, listed := range covered {
		message, ok := index.Message(typeName)
		if !ok {
			continue
		}
		name := strings.TrimPrefix(typeName, ".")
		for _, field := range message.Field {
			declared := 0
			for _, group := range framedWhenSet[typeName] {
				if group.contains(field.Number) {
					declared++
				}
			}
			if inRanges(framedWithoutVector[typeName], field.Number) {
				declared++
			}
			switch {
			case declared > 1:
				*problems = append(*problems, fmt.Sprintf("%s: field %d (%s) is declared more than once", name, field.Number, field.Name))
			case declared == 0 && !listed[field.Number]:
				*problems = append(*problems, fmt.Sprintf("%s: field %d (%s) is in no vector; add it to framedWhenSet if it is framed only when set, or to framedWithoutVector", name, field.Number, field.Name))
			}
		}
	}
	for _, typeName := range declaredMessages() {
		message, ok := index.Message(typeName)
		if !ok || covered[typeName] == nil {
			*problems = append(*problems, fmt.Sprintf("%s: declared, but no vector reaches it", strings.TrimPrefix(typeName, ".")))
			continue
		}
		ranges := slices.Clone(framedWithoutVector[typeName])
		for _, group := range framedWhenSet[typeName] {
			ranges = append(ranges, group.numbers...)
		}
		for _, r := range ranges {
			for _, end := range r {
				if !slices.ContainsFunc(message.Field, func(field protoimage.Field) bool { return field.Number == end }) {
					*problems = append(*problems, fmt.Sprintf("%s: declared field %d does not exist", strings.TrimPrefix(typeName, "."), end))
				}
			}
		}
	}
}

func declaredMessages() []string {
	var names []string
	for name := range framedWhenSet {
		names = append(names, name)
	}
	for name := range framedWithoutVector {
		names = append(names, name)
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// framedValue is what is known of one value in a frame without the parameters: its
// length, and its content when it is a group's tag.
type framedValue struct {
	width string
	tag   uint32
}

// mayEqual reports whether some parameters give both values the same bytes.
func (v framedValue) mayEqual(other framedValue) bool {
	return v.width == other.width && (v.tag == 0 || other.tag == 0 || v.tag == other.tag)
}

// checkOptionalFrames requires that no two choices of the optional groups of a
// message can give frames with the same bytes. A frame carries lengths and values
// but, apart from the tags, no field numbers, so two different bodies could
// otherwise have the same params hash. The groups come from framedWhenSet, which
// checkCoverage keeps complete: a new optional field is covered by itself.
func checkOptionalFrames(index *protoimage.Index, typeName string, problems *[]string) {
	message, ok := index.Message(typeName)
	if !ok {
		*problems = append(*problems, fmt.Sprintf("%s is missing from the descriptor", typeName))
		return
	}
	groups := framedWhenSet[typeName]
	values := make([][]framedValue, len(groups))
	for i, group := range groups {
		if group.tag != 0 {
			values[i] = append(values[i], framedValue{width: "4", tag: group.tag})
		}
		for _, numbers := range group.numbers {
			for number := numbers[0]; number <= numbers[1]; number++ {
				for _, field := range message.Field {
					if field.Number == number {
						values[i] = append(values[i], framedValue{width: framedWidth(field)})
					}
				}
			}
		}
	}
	frames := make([][]framedValue, 1<<len(groups))
	for choice := range frames {
		for i := range groups {
			if choice&(1<<i) != 0 {
				frames[choice] = append(frames[choice], values[i]...)
			}
		}
		for other := 0; other < choice; other++ {
			if slices.EqualFunc(frames[choice], frames[other], framedValue.mayEqual) {
				*problems = append(*problems, fmt.Sprintf("%s: optional groups %v and %v can have the same frame",
					strings.TrimPrefix(typeName, "."), chosenGroups(groups, other), chosenGroups(groups, choice)))
			}
		}
	}
}

func chosenGroups(groups []optionalGroup, choice int) [][][2]int {
	var chosen [][][2]int
	for i, group := range groups {
		if choice&(1<<i) != 0 {
			chosen = append(chosen, group.numbers)
		}
	}
	return chosen
}

// framedWidth names the length of a field's value in a frame. A repeated field is
// framed only when it is not empty; with its element count and one element it is
// longer than any scalar.
func framedWidth(field protoimage.Field) string {
	switch {
	case field.Repeated():
		return "repeated"
	case field.Type == "TYPE_UINT64":
		return "8"
	case field.Type == "TYPE_UINT32" || field.Type == "TYPE_ENUM":
		return "4"
	case field.Type == "TYPE_BOOL":
		return "1"
	default:
		return field.Type
	}
}

// compare requires the fixture frame to list exactly the message's fields, by
// name, in ascending field-number order, and recurses into singular message
// fields. A repeated field is a frame that starts with element_count. A
// versioned frame lists only the fields its own version frames.
func compare(index *protoimage.Index, typeName string, got []fixtureField, where string, roots rootVersions, covered coverage, problems *[]string) int {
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
	var optional []protoimage.Field
	for _, group := range framedWhenSet[typeName] {
		var members []protoimage.Field
		for _, numbers := range group.numbers {
			for _, field := range fields {
				if field.Number >= numbers[0] && field.Number <= numbers[1] {
					members = append(members, field)
				}
			}
		}
		listed := slices.ContainsFunc(members, func(field protoimage.Field) bool {
			return slices.ContainsFunc(got, func(have fixtureField) bool { return have.Name == field.Name })
		})
		fields = slices.DeleteFunc(fields, func(field protoimage.Field) bool { return group.contains(field.Number) })
		if !listed {
			continue
		}
		if group.tag != 0 {
			optional = append(optional, protoimage.Field{Name: groupTagName, Type: "TYPE_UINT32"})
		}
		optional = append(optional, members...)
	}
	fields = append(fields, optional...)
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
	if covered[typeName] == nil {
		covered[typeName] = map[int]bool{}
	}
	count := 0
	for i, field := range fields {
		covered[typeName][field.Number] = true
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
			count += compare(index, field.TypeName, got[i].Fields, path, roots, covered, problems)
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
