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
	"math/bits"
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

// frameGroup is a group of fields that a canonical frame carries only when at least
// one of them is set.
type frameGroup struct {
	// lead is a uint32 framed in front of the group, 0 for none. A fixture lists it
	// as a field of the name group_lead.
	lead   int
	fields []int
}

const groupLead = "group_lead"

func fieldRange(first, last int) []int {
	fields := make([]int, 0, last-first+1)
	for number := first; number <= last; number++ {
		fields = append(fields, number)
	}
	return fields
}

// framedWhenSet maps a params message to its groups, in the order of the frame. The
// groups follow every other field of the message. A fixture lists all fields of a
// group or none.
var framedWhenSet = map[string][]frameGroup{
	".task.v1.DispatchParamsV1": {
		{fields: fieldRange(24, 25)}, {fields: fieldRange(31, 31)}, {fields: fieldRange(32, 32)}, {fields: fieldRange(33, 35)},
	},
	".task.v1.VerificationParamsV1": {
		{fields: fieldRange(193, 198)},
		{lead: 199, fields: []int{199, 200, 214, 215}},
		{lead: 230, fields: fieldRange(230, 231)},
		{lead: 232, fields: fieldRange(232, 237)},
		{lead: 238, fields: fieldRange(238, 238)},
		{lead: 209, fields: append([]int{209, 211, 212, 213}, fieldRange(240, 244)...)},
		{lead: 246, fields: fieldRange(246, 249)},
		{lead: 250, fields: fieldRange(250, 250)},
		{lead: 251, fields: fieldRange(251, 251)},
	},
	".task.v1.TaskFeeParamsV1":  {{fields: fieldRange(16, 16)}},
	".hub.v1.EconomicsParamsV1": {{fields: fieldRange(7, 7)}},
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
	var fixturePaths []string
	flag.Func("fixture", "parameter commitment fixture; give the flag once for each, all of them together list every field", func(path string) error {
		fixturePaths = append(fixturePaths, path)
		return nil
	})
	flag.Parse()

	count, err := verify(*imagePath, fixturePaths)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("verified %d parameter field(s) against the descriptor\n", count)
}

func verify(imagePath string, fixturePaths []string) (int, error) {
	if len(fixturePaths) == 0 {
		return 0, fmt.Errorf("no -fixture given")
	}
	image, err := protoimage.Load(imagePath)
	if err != nil {
		return 0, err
	}
	index := protoimage.NewIndex(image)
	var vectors []fixtureVector
	for _, fixturePath := range fixturePaths {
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
		vectors = append(vectors, doc.Vectors...)
	}
	var problems []string
	for typeName := range framedWhenSet {
		checkOptionalFrames(index, typeName, &problems)
	}
	listed := coverage{}
	count := 0
	for _, vector := range vectors {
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
		count += compare(index, "."+vector.ProtoMessage, params.Fields, vector.Name+".params", rootVersions{}, listed, &problems)
	}
	if len(problems) == 0 {
		checkCoverage(index, listed, &problems)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return 0, fmt.Errorf("parameter fixture does not cover its messages:\n  %s", strings.Join(problems, "\n  "))
	}
	return count, nil
}

// coverage records, for each params message the vectors reach, the field numbers
// they list.
type coverage map[string]map[int]bool

// checkCoverage requires that some vector lists every field of every message the
// vectors reach. compare leaves out a field that the version of a body does not
// frame, or that belongs to a group the body does not set. Without a vector that
// does frame it, such a field would be checked nowhere.
func checkCoverage(index *protoimage.Index, listed coverage, problems *[]string) {
	for typeName, numbers := range listed {
		message, ok := index.Message(typeName)
		if !ok {
			continue // compare reports it
		}
		for _, field := range message.Field {
			if !numbers[field.Number] {
				*problems = append(*problems, fmt.Sprintf("%s: field %d (%s) is in no vector", strings.TrimPrefix(typeName, "."), field.Number, field.Name))
			}
		}
	}
}

// checkOptionalFrames requires that no two choices of the groups of a message give
// frames of the same shape. A frame carries lengths and values but no field numbers,
// so two different bodies of one shape can have the same bytes, and with them the
// same params hash. Where the first group that only one of them has and the next
// group of the other start with different lead numbers, at the same offset, they
// cannot. The groups come from framedWhenSet: a new optional field is
// covered as soon as it is listed there, which the fixture comparison requires.
func checkOptionalFrames(index *protoimage.Index, typeName string, problems *[]string) {
	message, ok := index.Message(typeName)
	if !ok {
		*problems = append(*problems, fmt.Sprintf("%s is missing from the descriptor", typeName))
		return
	}
	name := strings.TrimPrefix(typeName, ".")
	byNumber := map[int]protoimage.Field{}
	for _, field := range message.Field {
		byNumber[field.Number] = field
	}
	groups := framedWhenSet[typeName]
	first := groups[0].fields[0]
	widths := make([]string, len(groups))
	for i, group := range groups {
		if group.lead != 0 {
			widths[i] = "4 "
		}
		for _, number := range group.fields {
			field, known := byNumber[number]
			if !known {
				*problems = append(*problems, fmt.Sprintf("%s: optional field %d is missing from the descriptor", name, number))
				return
			}
			widths[i] += framedWidth(field) + " "
			delete(byNumber, number)
		}
	}
	for number := range byNumber {
		if number > first {
			*problems = append(*problems, fmt.Sprintf("%s: field %d follows an optional group and is in none", name, number))
		}
	}
	shapes := map[string][]int{}
	numbers := func(choice int) (chosen [][]int) {
		for i, group := range groups {
			if choice&(1<<i) != 0 {
				chosen = append(chosen, group.fields)
			}
		}
		return chosen
	}
	for choice := 0; choice < 1<<len(groups); choice++ {
		shape := ""
		for i, group := range groups {
			if choice&(1<<i) != 0 {
				shape += widths[i]
			}
		}
		if at := slices.IndexFunc(shapes[shape], func(other int) bool { return !leadsDiffer(groups, choice, other) }); at >= 0 {
			*problems = append(*problems, fmt.Sprintf("%s: optional fields %v and %v have the same frame shape", name, numbers(shapes[shape][at]), numbers(choice)))
			continue
		}
		shapes[shape] = append(shapes[shape], choice)
	}
}

// leadsDiffer reports whether two choices of groups, equal up to the first group that
// only one of them has, go on with different lead numbers.
func leadsDiffer(groups []frameGroup, a, b int) bool {
	first := bits.TrailingZeros(uint(a ^ b))
	next := func(choice int) int {
		if rest := choice >> first; rest != 0 {
			return groups[first+bits.TrailingZeros(uint(rest))].lead
		}
		return 0
	}
	one, other := next(a), next(b)
	return one != 0 && other != 0 && one != other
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
func compare(index *protoimage.Index, typeName string, got []fixtureField, where string, roots rootVersions, listed coverage, problems *[]string) int {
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
	// position is one place of the frame: a field, or the number that leads a group.
	type position struct {
		field protoimage.Field
		lead  int
	}
	var positions, optional []position
	for _, group := range framedWhenSet[typeName] {
		var inGroup []position
		isSet := false
		fields = slices.DeleteFunc(fields, func(field protoimage.Field) bool {
			if !slices.Contains(group.fields, field.Number) {
				return false
			}
			inGroup = append(inGroup, position{field: field})
			isSet = isSet || slices.ContainsFunc(got, func(have fixtureField) bool { return have.Name == field.Name })
			return true
		})
		if !isSet {
			continue
		}
		if group.lead != 0 {
			optional = append(optional, position{field: protoimage.Field{Name: groupLead}, lead: group.lead})
		}
		optional = append(optional, inGroup...)
	}
	for _, field := range fields {
		positions = append(positions, position{field: field})
	}
	positions = append(positions, optional...)
	roots = roots.with(typeName, got)
	want := make([]string, len(positions))
	for i, at := range positions {
		want[i] = at.field.Name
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
	if listed[typeName] == nil {
		listed[typeName] = map[int]bool{}
	}
	count := 0
	for i, at := range positions {
		field := at.field
		listed[typeName][field.Number] = true
		path := where + "." + field.Name
		switch {
		case at.lead != 0:
			if got[i].Type != "uint32" || string(got[i].Value) != strconv.Itoa(at.lead) {
				*problems = append(*problems, fmt.Sprintf("%s: a group is led by %s, not by the uint32 %d", path, got[i].Value, at.lead))
			}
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
			count += compare(index, field.TypeName, got[i].Fields, path, roots, listed, problems)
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
