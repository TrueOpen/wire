package dispatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Transport headers and magic framing for 3-segment canonical text delivery (Cortex -> Nexus).
const (
	BillingSegmentsHeader    = "Trueopen-Billing-Segments"
	BillingSegmentSpecHeader = "Trueopen-Billing-Segment-Spec"

	// workerMetaV2BodyMagic prefixes a combined WorkerMeta HTTP body carrying both
	// EncodeTokenIDs(ids) and 3-segment canonical bytes while remaining 100% distinguishable
	// from legacy raw EncodeTokenIDs(ids) (whose first 4 bytes are count <= 8,388,607 < 0x54524F50).
	workerMetaV2BodyMagic = "TROPBMV2"
)

// CanonicalTextSegmentsV1 holds the 3 separated canonical output segments (C6 §2.1 N-11):
// visible UTF-8 content, reasoning UTF-8 content, and tool calls (name + raw arguments only).
type CanonicalTextSegmentsV1 struct {
	VisibleUTF8   []byte
	ReasoningUTF8 []byte
	ToolCalls     []CanonicalToolCall
}

// SegmentParserSpecV1 describes the profile's reasoning and tool-call template grammar
// transmitted on UploadTaskOutputStream so Nexus splits streamed frames identically to Cortex & SDK.
type SegmentParserSpecV1 struct {
	ReasoningParser        string `json:"reasoning_parser,omitempty"`
	StartsInReasoningBlock bool   `json:"starts_in_reasoning_block,omitempty"`
	ReasoningOpenTag       string `json:"reasoning_open_tag,omitempty"`
	ReasoningCloseTag      string `json:"reasoning_close_tag,omitempty"`
	ToolCallParser         string `json:"tool_call_parser,omitempty"`
}

// EncodeSegmentParserSpecHeader encodes SegmentParserSpecV1 as base64url JSON.
func EncodeSegmentParserSpecHeader(spec SegmentParserSpecV1) (string, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeSegmentParserSpecHeader decodes a BillingSegmentSpecHeader value.
func DecodeSegmentParserSpecHeader(encoded string) (SegmentParserSpecV1, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return SegmentParserSpecV1{}, fmt.Errorf("empty segment spec header")
	}
	if len(trimmed) > 4096 {
		return SegmentParserSpecV1{}, fmt.Errorf("segment spec header too large")
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return SegmentParserSpecV1{}, err
	}
	var out SegmentParserSpecV1
	if err := json.Unmarshal(raw, &out); err != nil {
		return SegmentParserSpecV1{}, err
	}
	return out, nil
}

// EncodeCanonicalSegmentsV1 serializes CanonicalTextSegmentsV1 deterministically without tool-call ID/Type.
// Wire layout:
//
//	u32_be(len(visible)) || visible ||
//	u32_be(len(reasoning)) || reasoning ||
//	u32_be(len(tool_calls)) || repeated(u32_be(len(name)) || name || u32_be(len(args)) || args)
func EncodeCanonicalSegmentsV1(seg CanonicalTextSegmentsV1) []byte {
	ordered := orderedCanonicalToolCalls(seg.ToolCalls)
	size := 4 + len(seg.VisibleUTF8) + 4 + len(seg.ReasoningUTF8) + 4
	for _, tc := range ordered {
		size += 4 + len(tc.Name) + 4 + len(tc.Arguments)
	}
	buf := make([]byte, 0, size)
	var tmp [4]byte
	putBytes := func(b []byte) {
		binary.BigEndian.PutUint32(tmp[:], uint32(len(b)))
		buf = append(buf, tmp[:]...)
		buf = append(buf, b...)
	}
	putBytes(seg.VisibleUTF8)
	putBytes(seg.ReasoningUTF8)
	binary.BigEndian.PutUint32(tmp[:], uint32(len(ordered)))
	buf = append(buf, tmp[:]...)
	for _, tc := range ordered {
		putBytes([]byte(tc.Name))
		putBytes(tc.Arguments)
	}
	return buf
}

// DecodeCanonicalSegmentsV1 decodes bytes produced by EncodeCanonicalSegmentsV1.
func DecodeCanonicalSegmentsV1(raw []byte) (CanonicalTextSegmentsV1, error) {
	pos := 0
	readSlice := func() ([]byte, error) {
		if pos+4 > len(raw) {
			return nil, fmt.Errorf("truncated canonical segments frame")
		}
		n := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		if n < 0 || pos+n > len(raw) {
			return nil, fmt.Errorf("canonical segment slice out of bounds")
		}
		s := append([]byte(nil), raw[pos:pos+n]...)
		pos += n
		return s, nil
	}
	vis, err := readSlice()
	if err != nil {
		return CanonicalTextSegmentsV1{}, err
	}
	reas, err := readSlice()
	if err != nil {
		return CanonicalTextSegmentsV1{}, err
	}
	if pos+4 > len(raw) {
		return CanonicalTextSegmentsV1{}, fmt.Errorf("truncated tool_calls count")
	}
	tcCount := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if tcCount < 0 || tcCount > 4096 {
		return CanonicalTextSegmentsV1{}, fmt.Errorf("invalid tool_calls count %d", tcCount)
	}
	var tools []CanonicalToolCall
	if tcCount > 0 {
		tools = make([]CanonicalToolCall, 0, tcCount)
		for i := 0; i < tcCount; i++ {
			nameBytes, nErr := readSlice()
			if nErr != nil {
				return CanonicalTextSegmentsV1{}, nErr
			}
			argsBytes, aErr := readSlice()
			if aErr != nil {
				return CanonicalTextSegmentsV1{}, aErr
			}
			tools = append(tools, CanonicalToolCall{
				Index:     uint32(i),
				Name:      string(nameBytes),
				Arguments: argsBytes,
			})
		}
	}
	if pos != len(raw) {
		return CanonicalTextSegmentsV1{}, fmt.Errorf("trailing bytes in canonical segments frame")
	}
	return CanonicalTextSegmentsV1{
		VisibleUTF8:   vis,
		ReasoningUTF8: reas,
		ToolCalls:     tools,
	}, nil
}

// EncodeWorkerBillingMetaBody encodes generated token IDs together with optional 3-segment
// canonical text segments for POST /v1/billing/worker-meta/{session_id}/{task_id}.
// When seg == nil, emits plain EncodeTokenIDs(ids) for strict wire compatibility.
func EncodeWorkerBillingMetaBody(ids []uint32, seg *CanonicalTextSegmentsV1) ([]byte, error) {
	rawIDs, err := EncodeTokenIDs(ids)
	if err != nil {
		return nil, err
	}
	if seg == nil {
		return rawIDs, nil
	}
	segBytes := EncodeCanonicalSegmentsV1(*seg)
	out := make([]byte, 0, len(workerMetaV2BodyMagic)+4+len(rawIDs)+4+len(segBytes))
	out = append(out, []byte(workerMetaV2BodyMagic)...)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], uint32(len(rawIDs)))
	out = append(out, tmp[:]...)
	out = append(out, rawIDs...)
	binary.BigEndian.PutUint32(tmp[:], uint32(len(segBytes)))
	out = append(out, tmp[:]...)
	out = append(out, segBytes...)
	return out, nil
}

// DecodeWorkerBillingMetaBody decodes either a combined V2 body (token IDs + 3 segments)
// or a plain V1 EncodeTokenIDs body.
func DecodeWorkerBillingMetaBody(raw []byte) ([]uint32, *CanonicalTextSegmentsV1, error) {
	if len(raw) >= len(workerMetaV2BodyMagic)+8 && string(raw[:len(workerMetaV2BodyMagic)]) == workerMetaV2BodyMagic {
		pos := len(workerMetaV2BodyMagic)
		idsLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		if idsLen < 4 || pos+idsLen+4 > len(raw) {
			return nil, nil, fmt.Errorf("%w: malformed V2 worker billing meta body", ErrTokenIDsEncoding)
		}
		ids, err := DecodeTokenIDs(raw[pos : pos+idsLen])
		if err != nil {
			return nil, nil, err
		}
		pos += idsLen
		segLen := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4
		if segLen < 0 || pos+segLen != len(raw) {
			return nil, nil, fmt.Errorf("%w: malformed V2 canonical segments length", ErrTokenIDsEncoding)
		}
		seg, err := DecodeCanonicalSegmentsV1(raw[pos : pos+segLen])
		if err != nil {
			return nil, nil, err
		}
		return ids, &seg, nil
	}
	ids, err := DecodeTokenIDs(raw)
	if err != nil {
		return nil, nil, err
	}
	return ids, nil, nil
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func leadingASCIIWhitespaceLen(b []byte) int {
	i := 0
	for i < len(b) && isASCIIWhitespace(b[i]) {
		i++
	}
	return i
}

func isAllASCIIWhitespace(b []byte) bool {
	for _, c := range b {
		if !isASCIIWhitespace(c) {
			return false
		}
	}
	return true
}

func trimBothASCIILF(b []byte) []byte {
	start := 0
	for start < len(b) && b[start] == '\n' {
		start++
	}
	end := len(b)
	for end > start && b[end-1] == '\n' {
		end--
	}
	return b[start:end]
}

func trimLeadingASCIILF(b []byte) []byte {
	start := 0
	for start < len(b) && b[start] == '\n' {
		start++
	}
	return b[start:]
}

// SplitCanonicalTextSegments deterministically splits raw committed model output bytes into
// (VisibleUTF8, ReasoningUTF8, ToolCalls) according to docs/REASONING_PARSER_V1.md and
// docs/TOOL_CALL_PARSER_V1.md. When raw exhibits reasoning or tool-call markers not covered by
// spec, uncoveredReason is non-empty so callers safely classify the task as RULE_UNCOVERED.
func SplitCanonicalTextSegments(raw []byte, spec *BillingTemplateSpecV1) (CanonicalTextSegmentsV1, string) {
	if spec == nil {
		return CanonicalTextSegmentsV1{VisibleUTF8: append([]byte(nil), raw...)}, "missing_billing_template_spec"
	}

	rParser := strings.ToLower(strings.TrimSpace(spec.ReasoningParser))
	tParser := strings.ToLower(strings.TrimSpace(spec.ToolCallParser))

	openThink := spec.ReasoningOpenTag
	closeThink := spec.ReasoningCloseTag
	implicitReasoning := spec.StartsInReasoningBlock || rParser == "qwen3" || rParser == "qwen3@1" || rParser == "glm47" || rParser == "glm47@1"
	if implicitReasoning {
		if len(openThink) == 0 {
			openThink = []byte("<think>")
		}
		if len(closeThink) == 0 {
			closeThink = []byte("</think>")
		}
	} else if rParser != "" && rParser != "none" {
		// Unrecognized reasoning parser pinned on profile -> safe RULE_UNCOVERED degradation.
		return CanonicalTextSegmentsV1{VisibleUTF8: append([]byte(nil), raw...)}, "uncovered_reasoning_parser"
	}

	var (
		reasoning     []byte
		remainder     []byte
		reasoningOpen bool
	)

	switch {
	case implicitReasoning:
		w := leadingASCIIWhitespaceLen(raw)
		spanStart := 0
		if len(openThink) > 0 && bytes.HasPrefix(raw[w:], openThink) {
			spanStart = w + len(openThink)
		}
		if idx := bytes.Index(raw[spanStart:], closeThink); idx >= 0 {
			reasoning = append([]byte(nil), trimBothASCIILF(raw[spanStart:spanStart+idx])...)
			remainder = trimLeadingASCIILF(raw[spanStart+idx+len(closeThink):])
		} else {
			// Unclosed implicit reasoning: entire output is reasoning, tool parser does not run (REASONING_PARSER_V1).
			reasoning = append([]byte(nil), trimBothASCIILF(raw[spanStart:])...)
			remainder = nil
			reasoningOpen = true
		}

	case len(openThink) > 0 && len(closeThink) > 0:
		w := leadingASCIIWhitespaceLen(raw)
		if bytes.HasPrefix(raw[w:], openThink) {
			spanStart := w + len(openThink)
			if idx := bytes.Index(raw[spanStart:], closeThink); idx >= 0 {
				reasoning = append([]byte(nil), trimBothASCIILF(raw[spanStart:spanStart+idx])...)
				remainder = trimLeadingASCIILF(raw[spanStart+idx+len(closeThink):])
			} else {
				reasoning = append([]byte(nil), trimBothASCIILF(raw[spanStart:])...)
				remainder = nil
				reasoningOpen = true
			}
		} else if bytes.Contains(raw, closeThink) {
			// Output contains a closing </think> without a leading <think> while StartsInReasoningBlock is false!
			return CanonicalTextSegmentsV1{VisibleUTF8: append([]byte(nil), raw...)}, "uncovered_preinserted_reasoning_template"
		} else {
			remainder = raw
		}

	default:
		if bytes.Contains(raw, []byte("</think>")) || bytes.HasPrefix(raw[leadingASCIIWhitespaceLen(raw):], []byte("<think>")) {
			return CanonicalTextSegmentsV1{VisibleUTF8: append([]byte(nil), raw...)}, "uncovered_reasoning_template"
		}
		remainder = raw
	}

	if reasoningOpen || len(remainder) == 0 {
		return CanonicalTextSegmentsV1{
			VisibleUTF8:   append([]byte(nil), remainder...),
			ReasoningUTF8: reasoning,
		}, ""
	}

	openTool := spec.ToolCallOpenTag
	if len(openTool) == 0 {
		openTool = []byte("<tool_call>")
	}
	closeTool := spec.ToolCallCloseTag
	if len(closeTool) == 0 {
		closeTool = []byte("</tool_call>")
	}

	if spec.UncoveredToolCallTemplate {
		if bytes.Contains(remainder, openTool) {
			return CanonicalTextSegmentsV1{
				VisibleUTF8:   append([]byte(nil), remainder...),
				ReasoningUTF8: reasoning,
			}, "uncovered_tool_call_template"
		}
		return CanonicalTextSegmentsV1{
			VisibleUTF8:   append([]byte(nil), remainder...),
			ReasoningUTF8: reasoning,
		}, ""
	}

	switch tParser {
	case "", "none":
		if bytes.Contains(remainder, openTool) && bytes.Contains(remainder, closeTool) {
			return CanonicalTextSegmentsV1{
				VisibleUTF8:   append([]byte(nil), remainder...),
				ReasoningUTF8: reasoning,
			}, "uncovered_tool_call_template"
		}
		return CanonicalTextSegmentsV1{
			VisibleUTF8:   append([]byte(nil), remainder...),
			ReasoningUTF8: reasoning,
		}, ""

	case "hermes", "hermes@1":
		vis, calls := parseToolCallsBlocks(remainder, openTool, closeTool, parseHermesToolCallPayload)
		return CanonicalTextSegmentsV1{
			VisibleUTF8:   vis,
			ReasoningUTF8: reasoning,
			ToolCalls:     calls,
		}, ""

	case "qwen3_coder", "qwen3_coder@1", "qwen3_xml", "qwen3_xml@1":
		vis, calls := parseToolCallsBlocks(remainder, openTool, closeTool, parseQwen3XMLToolCallPayload)
		return CanonicalTextSegmentsV1{
			VisibleUTF8:   vis,
			ReasoningUTF8: reasoning,
			ToolCalls:     calls,
		}, ""

	default:
		if bytes.Contains(remainder, openTool) {
			return CanonicalTextSegmentsV1{
				VisibleUTF8:   append([]byte(nil), remainder...),
				ReasoningUTF8: reasoning,
			}, "uncovered_tool_call_parser"
		}
		return CanonicalTextSegmentsV1{
			VisibleUTF8:   append([]byte(nil), remainder...),
			ReasoningUTF8: reasoning,
		}, ""
	}
}

type blockPayloadParser func(payload []byte) ([]CanonicalToolCall, bool)

// parseToolCallsBlocks implements the TOOL_CALL_PARSER_V1 Common contract block scanner
// and layout whitespace stripping between/after valid tool_call blocks.
func parseToolCallsBlocks(input, openMarker, closeMarker []byte, parseFn blockPayloadParser) ([]byte, []CanonicalToolCall) {
	type piece struct {
		raw       []byte
		isOutside bool
		isValidTC bool
	}
	var pieces []piece
	var calls []CanonicalToolCall

	pos := 0
	for pos < len(input) {
		rel := bytes.Index(input[pos:], openMarker)
		if rel < 0 {
			pieces = append(pieces, piece{raw: input[pos:], isOutside: true})
			break
		}
		if rel > 0 {
			pieces = append(pieces, piece{raw: input[pos : pos+rel], isOutside: true})
		}
		blockStart := pos + rel
		payloadStart := blockStart + len(openMarker)
		closeRel := bytes.Index(input[payloadStart:], closeMarker)
		if closeRel < 0 {
			// Unclosed block degrades to content verbatim.
			pieces = append(pieces, piece{raw: input[blockStart:], isOutside: false})
			break
		}
		payloadEnd := payloadStart + closeRel
		blockEnd := payloadEnd + len(closeMarker)
		parsed, ok := parseFn(input[payloadStart:payloadEnd])
		if ok && len(parsed) > 0 {
			for _, tc := range parsed {
				tc.Index = uint32(len(calls))
				calls = append(calls, tc)
			}
			pieces = append(pieces, piece{isValidTC: true})
		} else {
			pieces = append(pieces, piece{raw: input[blockStart:blockEnd], isOutside: false})
		}
		pos = blockEnd
	}

	if len(calls) == 0 {
		return append([]byte(nil), input...), nil
	}

	// TOOL_CALL_PARSER_V1 Common contract (Content):
	// An outside text segment that lies between two valid tool_call blocks, or after the last
	// valid tool_call block, and is ASCII whitespace only, is layout and is dropped.
	lastValidIdx := -1
	for i := len(pieces) - 1; i >= 0; i-- {
		if pieces[i].isValidTC {
			lastValidIdx = i
			break
		}
	}
	firstValidIdx := -1
	for i := 0; i < len(pieces); i++ {
		if pieces[i].isValidTC {
			firstValidIdx = i
			break
		}
	}

	var visible []byte
	for i, p := range pieces {
		if p.isValidTC {
			continue
		}
		if p.isOutside && isAllASCIIWhitespace(p.raw) {
			afterValid := firstValidIdx >= 0 && i > firstValidIdx
			// Drop if after the last valid block with no non-TC content after it, OR directly between valid blocks.
			if afterValid {
				prevIsValid := i > 0 && pieces[i-1].isValidTC
				nextIsValid := i+1 < len(pieces) && pieces[i+1].isValidTC
				isTrailingLayout := i == lastValidIdx+1 && i == len(pieces)-1
				if (prevIsValid && nextIsValid) || isTrailingLayout {
					continue
				}
			}
		}
		visible = append(visible, p.raw...)
	}
	return visible, calls
}

func trimASCIIWhitespace(b []byte) []byte {
	start := 0
	for start < len(b) && isASCIIWhitespace(b[start]) {
		start++
	}
	end := len(b)
	for end > start && isASCIIWhitespace(b[end-1]) {
		end--
	}
	return b[start:end]
}

// parseHermesToolCallPayload parses a hermes@1 JSON payload while preserving the exact raw
// JSON object bytes of "arguments" (no re-serialization, per docs/TOOL_CALL_PARSER_V1.md).
func parseHermesToolCallPayload(payload []byte) ([]CanonicalToolCall, bool) {
	trimmed := trimASCIIWhitespace(payload)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' || !utf8.Valid(trimmed) {
		return nil, false
	}
	var rawMap map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&rawMap); err != nil {
		return nil, false
	}
	// Ensure no trailing tokens after top-level JSON object.
	if dec.More() {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, false
	}

	rawName, hasName := rawMap["name"]
	if !hasName {
		return nil, false
	}
	var name string
	if err := json.Unmarshal(rawName, &name); err != nil {
		return nil, false
	}

	argsBytes := []byte("{}")
	if rawArgs, hasArgs := rawMap["arguments"]; hasArgs {
		cleanArgs := trimASCIIWhitespace(rawArgs)
		if len(cleanArgs) < 2 || cleanArgs[0] != '{' || cleanArgs[len(cleanArgs)-1] != '}' {
			return nil, false
		}
		var checkObj map[string]json.RawMessage
		if err := json.Unmarshal(cleanArgs, &checkObj); err != nil {
			return nil, false
		}
		argsBytes = append([]byte(nil), cleanArgs...)
	}

	return []CanonicalToolCall{{
		Name:      name,
		Arguments: argsBytes,
	}}, true
}

// parseQwen3XMLToolCallPayload parses qwen3_coder@1 / qwen3_xml@1 <function=NAME><parameter=KEY>VALUE</parameter></function>.
func parseQwen3XMLToolCallPayload(payload []byte) ([]CanonicalToolCall, bool) {
	if !utf8.Valid(payload) {
		return nil, false
	}
	const (
		fnOpenPrefix  = "<function="
		fnClose       = "</function>"
		paramOpenPref = "<parameter="
		paramClose    = "</parameter>"
	)
	p := trimASCIIWhitespace(payload)
	if len(p) == 0 {
		return nil, false
	}
	var out []CanonicalToolCall
	pos := 0
	for pos < len(p) {
		for pos < len(p) && isASCIIWhitespace(p[pos]) {
			pos++
		}
		if pos >= len(p) {
			break
		}
		if !bytes.HasPrefix(p[pos:], []byte(fnOpenPrefix)) {
			return nil, false
		}
		nameStart := pos + len(fnOpenPrefix)
		gt := bytes.IndexByte(p[nameStart:], '>')
		if gt <= 0 {
			return nil, false
		}
		fnNameBytes := p[nameStart : nameStart+gt]
		if bytes.IndexByte(fnNameBytes, '<') >= 0 || bytes.IndexByte(fnNameBytes, '\n') >= 0 {
			return nil, false
		}
		fnName := string(fnNameBytes)
		pos = nameStart + gt + 1

		type kv struct {
			k string
			v []byte
		}
		var params []kv
		seenKeys := make(map[string]bool)
		closedFn := false

		for pos < len(p) {
			for pos < len(p) && isASCIIWhitespace(p[pos]) {
				pos++
			}
			if bytes.HasPrefix(p[pos:], []byte(fnClose)) {
				pos += len(fnClose)
				closedFn = true
				break
			}
			if !bytes.HasPrefix(p[pos:], []byte(paramOpenPref)) {
				return nil, false
			}
			keyStart := pos + len(paramOpenPref)
			kgt := bytes.IndexByte(p[keyStart:], '>')
			if kgt <= 0 {
				return nil, false
			}
			keyBytes := p[keyStart : keyStart+kgt]
			if bytes.IndexByte(keyBytes, '<') >= 0 || bytes.IndexByte(keyBytes, '\n') >= 0 {
				return nil, false
			}
			key := string(keyBytes)
			if seenKeys[key] {
				return nil, false
			}
			seenKeys[key] = true
			valStart := keyStart + kgt + 1
			endRel := bytes.Index(p[valStart:], []byte(paramClose))
			if endRel < 0 {
				return nil, false
			}
			val := p[valStart : valStart+endRel]
			if len(val) > 0 && val[0] == '\n' {
				val = val[1:]
			}
			if len(val) > 0 && val[len(val)-1] == '\n' {
				val = val[:len(val)-1]
			}
			params = append(params, kv{k: key, v: val})
			pos = valStart + endRel + len(paramClose)
		}
		if !closedFn {
			return nil, false
		}

		var argsBuf bytes.Buffer
		argsBuf.WriteByte('{')
		for i, item := range params {
			if i > 0 {
				argsBuf.WriteByte(',')
			}
			writeToolCallJSONString(&argsBuf, []byte(item.k))
			argsBuf.WriteByte(':')
			writeToolCallJSONString(&argsBuf, item.v)
		}
		argsBuf.WriteByte('}')
		out = append(out, CanonicalToolCall{
			Name:      fnName,
			Arguments: argsBuf.Bytes(),
		})
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// writeToolCallJSONString implements the exact cross-language JSON string escaping
// frozen in docs/TOOL_CALL_PARSER_V1.md (never escaping <, >, &, or /).
func writeToolCallJSONString(buf *bytes.Buffer, raw []byte) {
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for _, b := range raw {
		switch b {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if b < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[b>>4])
				buf.WriteByte(hexDigits[b&0x0F])
			} else {
				buf.WriteByte(b)
			}
		}
	}
	buf.WriteByte('"')
}

// --- Production Template Spec & Vocabulary Directory Loader (Issue 3) ---

// ProfileTemplateSpecEntry pairs a (model_id, profile_version) with its BillingTemplateSpecV1.
type ProfileTemplateSpecEntry struct {
	ModelID        string
	ProfileVersion uint32
	Spec           BillingTemplateSpecV1
}

// LoadedBillingTemplateSpecs holds all specs loaded from a spec directory on Nexus startup.
type LoadedBillingTemplateSpecs struct {
	Profiles []ProfileTemplateSpecEntry
	Default  *BillingTemplateSpecV1
	// Skipped lists the spec files (or profiles inside them) that were not loaded, with why. A bad
	// spec file never stops the Builder: its profiles simply have no spec (RULE_UNCOVERED).
	Skipped []SkippedBillingTemplateSpec
}

// SkippedBillingTemplateSpec is one spec file, or one profile of a spec file, the loader skipped.
type SkippedBillingTemplateSpec struct {
	Path string
	// ModelID is the skipped profile's model id ("" when the whole file was skipped).
	ModelID string
	Reason  string
}

// BillingTemplateSpecFileSuffix is the file name suffix LoadBillingTemplateSpecsFromDir loads; any
// other file in the spec directory (tokenizer.json files, README, SOURCES.tsv) is ignored.
const BillingTemplateSpecFileSuffix = ".spec.json"

type billingTemplateSpecFileJSON struct {
	ModelID                   string                        `json:"model_id,omitempty"`
	ProfileVersion            uint32                        `json:"profile_version,omitempty"`
	IsDefault                 bool                          `json:"default,omitempty"`
	TokenizerJSONPath         string                        `json:"tokenizer_json_path,omitempty"`
	TokenizerConfigPath       string                        `json:"tokenizer_config_path,omitempty"`
	TokenizerSHA256           string                        `json:"tokenizer_sha256,omitempty"`
	TokenizerConfigSHA256     string                        `json:"tokenizer_config_sha256,omitempty"`
	HFRepo                    string                        `json:"hf_repo,omitempty"`
	HFRevision                string                        `json:"hf_revision,omitempty"`
	VocabB64                  []string                      `json:"vocab_b64,omitempty"`
	VocabHex                  []string                      `json:"vocab_hex,omitempty"`
	VocabUTF8                 []string                      `json:"vocab_utf8,omitempty"`
	StopTokenIDs              []uint32                      `json:"stop_token_ids,omitempty"`
	SpecialSilentTokens       []uint32                      `json:"special_silent_tokens,omitempty"`
	SpecialAddedTokens        []uint32                      `json:"special_added_tokens,omitempty"`
	StopSequences             []string                      `json:"stop_sequences,omitempty"`
	MaxOutputTokens           uint64                        `json:"max_output_tokens,omitempty"`
	ReasoningOpenTag          string                        `json:"reasoning_open_tag,omitempty"`
	ReasoningCloseTag         string                        `json:"reasoning_close_tag,omitempty"`
	StartsInReasoningBlock    bool                          `json:"starts_in_reasoning_block,omitempty"`
	ReasoningParser           string                        `json:"reasoning_parser,omitempty"`
	ToolCallParser            string                        `json:"tool_call_parser,omitempty"`
	ToolCallOpenTag           string                        `json:"tool_call_open_tag,omitempty"`
	ToolCallCloseTag          string                        `json:"tool_call_close_tag,omitempty"`
	UncoveredToolCallTemplate bool                          `json:"uncovered_tool_call_template,omitempty"`
	MaxTokensPerImage         uint64                        `json:"max_tokens_per_image,omitempty"`
	PromptOverheadTokens      uint64                        `json:"prompt_template_overhead_tokens,omitempty"`
	ImageTokenAlgorithm       string                        `json:"image_token_algorithm,omitempty"`
	ImageFixedTokens          uint64                        `json:"image_fixed_tokens,omitempty"`
	ImageMaxTiles             uint64                        `json:"image_max_tiles,omitempty"`
	ImageTokensPerTile        uint64                        `json:"image_tokens_per_tile,omitempty"`
	RuleVersion               uint32                        `json:"rule_version,omitempty"`
	Profiles                  []billingTemplateSpecFileJSON `json:"profiles,omitempty"`
}

// BillingSpecLoadOptions configures LoadBillingTemplateSpecsFromDirWithOptions.
type BillingSpecLoadOptions struct {
	// HFHubCacheDirs are Hugging Face hub cache directories (the layout huggingface_hub writes:
	// <hub>/models--<owner>--<name>/snapshots/<revision>/<file>). A profile that pins its
	// tokenizer by sha256 and names hf_repo + hf_revision is also looked up there when its file is
	// not in the spec directory.
	HFHubCacheDirs []string
}

// LoadBillingTemplateSpecsFromDir reads the *.spec.json template specification files directly in
// dir (subdirectories and every other file are ignored). Only an unreadable dir is an error: a spec
// file that does not parse, or a profile whose vocabulary cannot be built, is skipped and listed in
// Skipped. A profile without model_id is skipped too unless it is marked "default": true; only an
// explicit default becomes the Builder-wide fallback spec.
//
// A profile that sets tokenizer_sha256 (and tokenizer_config_sha256 for a tokenizer_config.json) is
// loaded only from a file whose bytes hash to it: a missing file or a file with another hash skips
// the profile. See LoadBillingTemplateSpecsFromDirWithOptions.
func LoadBillingTemplateSpecsFromDir(dir string) (LoadedBillingTemplateSpecs, error) {
	return LoadBillingTemplateSpecsFromDirWithOptions(dir, BillingSpecLoadOptions{})
}

// LoadBillingTemplateSpecsFromDirWithOptions is LoadBillingTemplateSpecsFromDir that also looks a
// pinned tokenizer up in opts.HFHubCacheDirs.
func LoadBillingTemplateSpecsFromDirWithOptions(dir string, opts BillingSpecLoadOptions) (LoadedBillingTemplateSpecs, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return LoadedBillingTemplateSpecs{}, nil
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return LoadedBillingTemplateSpecs{}, fmt.Errorf("read billing template spec_dir %q: %w", cleanDir, err)
	}
	names := make([]string, 0, len(entries))
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(strings.ToLower(name), BillingTemplateSpecFileSuffix) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var out LoadedBillingTemplateSpecs
	skip := func(path, modelID, reason string) {
		out.Skipped = append(out.Skipped, SkippedBillingTemplateSpec{Path: path, ModelID: modelID, Reason: reason})
	}
	for _, name := range names {
		fullPath := filepath.Join(cleanDir, name)
		raw, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			skip(fullPath, "", "read: "+rErr.Error())
			continue
		}
		var doc billingTemplateSpecFileJSON
		if uErr := json.Unmarshal(raw, &doc); uErr != nil {
			skip(fullPath, "", "parse: "+uErr.Error())
			continue
		}
		items := doc.Profiles
		if len(items) == 0 {
			items = []billingTemplateSpecFileJSON{doc}
		}
		for _, item := range items {
			modelID := strings.TrimSpace(item.ModelID)
			if modelID == "" && !item.IsDefault {
				skip(fullPath, "", `profile has no model_id and is not marked "default": true`)
				continue
			}
			spec, sErr := buildTemplateSpecFromJSON(cleanDir, item, opts)
			if sErr != nil {
				skip(fullPath, modelID, "build: "+sErr.Error())
				continue
			}
			if item.IsDefault {
				cp := spec
				out.Default = &cp
			}
			if modelID != "" {
				ver := item.ProfileVersion
				if ver == 0 {
					ver = 1
				}
				out.Profiles = append(out.Profiles, ProfileTemplateSpecEntry{
					ModelID:        modelID,
					ProfileVersion: ver,
					Spec:           spec,
				})
			}
		}
	}
	return out, nil
}

func buildTemplateSpecFromJSON(baseDir string, item billingTemplateSpecFileJSON, opts BillingSpecLoadOptions) (BillingTemplateSpecV1, error) {
	var vocab [][]byte
	specialAdded := make(map[uint32]bool, len(item.SpecialAddedTokens))
	for _, id := range item.SpecialAddedTokens {
		specialAdded[id] = true
	}
	switch {
	case strings.TrimSpace(item.TokenizerSHA256) != "":
		loaded, specials, err := loadPinnedTokenizer(baseDir, item, opts)
		if err != nil {
			return BillingTemplateSpecV1{}, err
		}
		vocab = loaded
		for id := range specials {
			specialAdded[id] = true
		}
	case strings.TrimSpace(item.TokenizerConfigSHA256) != "":
		return BillingTemplateSpecV1{}, fmt.Errorf("tokenizer_config_sha256 is set but tokenizer_sha256 is not")
	case strings.TrimSpace(item.TokenizerJSONPath) != "":
		tokPath := strings.TrimSpace(item.TokenizerJSONPath)
		if !filepath.IsAbs(tokPath) {
			tokPath = filepath.Join(baseDir, tokPath)
		}
		cfgPath := strings.TrimSpace(item.TokenizerConfigPath)
		if cfgPath != "" && !filepath.IsAbs(cfgPath) {
			cfgPath = filepath.Join(baseDir, cfgPath)
		}
		var loaded [][]byte
		var specials map[uint32]bool
		var err error
		if cfgPath != "" {
			loaded, specials, err = LoadHFTokenizerJSONWithConfig(tokPath, cfgPath)
		} else {
			loaded, specials, err = LoadHFTokenizerJSON(tokPath)
		}
		if err != nil {
			return BillingTemplateSpecV1{}, err
		}
		vocab = loaded
		for id := range specials {
			specialAdded[id] = true
		}
	case len(item.VocabB64) > 0:
		vocab = make([][]byte, len(item.VocabB64))
		for i, enc := range item.VocabB64 {
			if enc == "" {
				continue
			}
			b, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				return BillingTemplateSpecV1{}, fmt.Errorf("vocab_b64[%d]: %w", i, err)
			}
			vocab[i] = b
		}
	case len(item.VocabHex) > 0:
		vocab = make([][]byte, len(item.VocabHex))
		for i, hx := range item.VocabHex {
			clean := strings.TrimPrefix(strings.TrimSpace(hx), "0x")
			if clean == "" {
				continue
			}
			b, err := hex.DecodeString(clean)
			if err != nil {
				return BillingTemplateSpecV1{}, fmt.Errorf("vocab_hex[%d]: %w", i, err)
			}
			vocab[i] = b
		}
	case len(item.VocabUTF8) > 0:
		vocab = make([][]byte, len(item.VocabUTF8))
		for i, s := range item.VocabUTF8 {
			if s != "" {
				vocab[i] = []byte(s)
			}
		}
	}
	if len(vocab) == 0 {
		return BillingTemplateSpecV1{}, fmt.Errorf("spec has empty vocabulary")
	}

	stopIDs := make(map[uint32]bool, len(item.StopTokenIDs))
	for _, id := range item.StopTokenIDs {
		stopIDs[id] = true
	}
	silentIDs := make(map[uint32]bool, len(item.SpecialSilentTokens))
	for _, id := range item.SpecialSilentTokens {
		silentIDs[id] = true
	}
	var stopSeqs [][]byte
	for _, s := range item.StopSequences {
		if s != "" {
			stopSeqs = append(stopSeqs, []byte(s))
		}
	}
	ruleVer := item.RuleVersion
	if ruleVer == 0 {
		ruleVer = DefaultBillingRuleVersion
	}

	return BillingTemplateSpecV1{
		VocabRawBytes:             vocab,
		StopTokenIDs:              stopIDs,
		SpecialSilentTokens:       silentIDs,
		SpecialAddedTokens:        specialAdded,
		StopSequences:             stopSeqs,
		MaxOutputTokens:           item.MaxOutputTokens,
		ReasoningOpenTag:          []byte(item.ReasoningOpenTag),
		ReasoningCloseTag:         []byte(item.ReasoningCloseTag),
		StartsInReasoningBlock:    item.StartsInReasoningBlock,
		ReasoningParser:           strings.TrimSpace(item.ReasoningParser),
		ToolCallParser:            strings.TrimSpace(item.ToolCallParser),
		ToolCallOpenTag:           []byte(item.ToolCallOpenTag),
		ToolCallCloseTag:          []byte(item.ToolCallCloseTag),
		UncoveredToolCallTemplate: item.UncoveredToolCallTemplate,
		MaxTokensPerImage:         item.MaxTokensPerImage,
		PromptOverheadTokens:      item.PromptOverheadTokens,
		ImageTokenAlgorithm:       strings.TrimSpace(item.ImageTokenAlgorithm),
		ImageFixedTokens:          item.ImageFixedTokens,
		ImageMaxTiles:             item.ImageMaxTiles,
		ImageTokensPerTile:        item.ImageTokensPerTile,
		RuleVersion:               ruleVer,
	}, nil
}

// MaxBillingTokenizerFileBytes bounds a tokenizer.json or tokenizer_config.json read for a spec.
// Real tokenizer.json files are 7-20 MiB.
const MaxBillingTokenizerFileBytes = 64 << 20

// hfRepoIDPattern is a Hugging Face "owner/name" repository id; hfRevisionPattern is a full commit
// id, the only revision a hub snapshot directory is named by (same rules as Cortex's
// modelmanifest).
var (
	hfRepoIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	hfRevisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// HFHubSnapshotPath is where a Hugging Face hub cache keeps file of repo at revision:
// <hub>/models--<owner>--<name>/snapshots/<revision>/<file>. It returns "" when repo or revision
// cannot name a snapshot (revision must be a 40-hex commit id).
func HFHubSnapshotPath(hub, repo, revision, file string) string {
	hub, repo, revision = strings.TrimSpace(hub), strings.TrimSpace(repo), strings.TrimSpace(revision)
	if hub == "" || !hfRepoIDPattern.MatchString(repo) || strings.Contains(repo, "..") || !hfRevisionPattern.MatchString(revision) {
		return ""
	}
	return filepath.Join(hub, "models--"+strings.ReplaceAll(repo, "/", "--"), "snapshots", revision, file)
}

func parsePinnedSHA256(field, value string) ([32]byte, error) {
	var out [32]byte
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(value), "sha256:"))
	if len(clean) != 64 {
		return out, fmt.Errorf("%s %q must be 64 hex characters", field, value)
	}
	if _, err := hex.Decode(out[:], []byte(clean)); err != nil {
		return out, fmt.Errorf("%s %q must be 64 hex characters", field, value)
	}
	return out, nil
}

func readBoundedSpecFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, MaxBillingTokenizerFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBillingTokenizerFileBytes {
		return nil, fmt.Errorf("file is above %d bytes", MaxBillingTokenizerFileBytes)
	}
	return body, nil
}

// readPinnedFile returns the bytes of the first candidate that hashes to want: localPath (when
// set), then the hub snapshot of item's hf_repo@hf_revision in each opts.HFHubCacheDirs. The sha256
// is the only thing that makes a copy trustworthy; a candidate with another hash is passed over.
func readPinnedFile(label, localPath, hubFile string, want [32]byte, item billingTemplateSpecFileJSON, opts BillingSpecLoadOptions) ([]byte, string, error) {
	var candidates []string
	if localPath != "" {
		candidates = append(candidates, localPath)
	}
	for _, hub := range opts.HFHubCacheDirs {
		if p := HFHubSnapshotPath(hub, item.HFRepo, item.HFRevision, hubFile); p != "" {
			candidates = append(candidates, p)
		}
	}
	wantHex := hex.EncodeToString(want[:])
	if len(candidates) == 0 {
		return nil, "", fmt.Errorf("%s sha256:%s: no path and no hf hub cache snapshot (hf_repo %q, hf_revision %q) to read it from", label, wantHex, item.HFRepo, item.HFRevision)
	}
	failures := make([]string, 0, len(candidates))
	for _, path := range candidates {
		body, err := readBoundedSpecFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				failures = append(failures, path+": missing")
			} else {
				failures = append(failures, fmt.Sprintf("%s: %v", path, err))
			}
			continue
		}
		if got := sha256.Sum256(body); got != want {
			failures = append(failures, fmt.Sprintf("%s: sha256 mismatch (file sha256:%s)", path, hex.EncodeToString(got[:])))
			continue
		}
		return body, path, nil
	}
	return nil, "", fmt.Errorf("%s sha256:%s not obtained: %s", label, wantHex, strings.Join(failures, "; "))
}

// loadPinnedTokenizer loads a profile's tokenizer.json pinned by tokenizer_sha256 and, when the
// profile names one (tokenizer_config_path and/or tokenizer_config_sha256), its tokenizer_config.json
// pinned by tokenizer_config_sha256. A pinned profile never picks up an unpinned sibling
// tokenizer_config.json: what it loads is exactly what the spec pins.
func loadPinnedTokenizer(baseDir string, item billingTemplateSpecFileJSON, opts BillingSpecLoadOptions) ([][]byte, map[uint32]bool, error) {
	want, err := parsePinnedSHA256("tokenizer_sha256", item.TokenizerSHA256)
	if err != nil {
		return nil, nil, err
	}
	tokPath := strings.TrimSpace(item.TokenizerJSONPath)
	if tokPath != "" && !filepath.IsAbs(tokPath) {
		tokPath = filepath.Join(baseDir, tokPath)
	}
	raw, rawPath, err := readPinnedFile("tokenizer.json", tokPath, "tokenizer.json", want, item, opts)
	if err != nil {
		return nil, nil, err
	}
	var rawCfg []byte
	cfgPath := strings.TrimSpace(item.TokenizerConfigPath)
	cfgSHA := strings.TrimSpace(item.TokenizerConfigSHA256)
	switch {
	case cfgSHA != "":
		wantCfg, err := parsePinnedSHA256("tokenizer_config_sha256", cfgSHA)
		if err != nil {
			return nil, nil, err
		}
		if cfgPath != "" && !filepath.IsAbs(cfgPath) {
			cfgPath = filepath.Join(baseDir, cfgPath)
		}
		if rawCfg, cfgPath, err = readPinnedFile("tokenizer_config.json", cfgPath, "tokenizer_config.json", wantCfg, item, opts); err != nil {
			return nil, nil, err
		}
	case cfgPath != "":
		return nil, nil, fmt.Errorf("tokenizer_config_path %q has no tokenizer_config_sha256 while tokenizer_sha256 is set", cfgPath)
	}
	return parseHFTokenizerJSON(raw, rawPath, rawCfg, cfgPath)
}

// LoadVocabFromHFTokenizerJSON builds a deterministic token_id -> raw byte slice table
// from a HuggingFace ByteLevel BPE / SentencePiece tokenizer.json file.
func LoadVocabFromHFTokenizerJSON(path string) ([][]byte, error) {
	vocab, _, err := LoadHFTokenizerJSON(path)
	return vocab, err
}

// LoadHFTokenizerJSON is LoadVocabFromHFTokenizerJSON that also returns the ids of the added
// tokens flagged special, which a detokenizer may render or skip (BillingTemplateSpecV1.SpecialAddedTokens).
// When the tokenizer_config.json that belongs to path exists (SiblingTokenizerConfigPath), its
// added_tokens_decoder is merged in as LoadHFTokenizerJSONWithConfig does.
func LoadHFTokenizerJSON(path string) ([][]byte, map[uint32]bool, error) {
	cfgPath := SiblingTokenizerConfigPath(path)
	if _, err := os.Stat(cfgPath); err != nil {
		cfgPath = ""
	}
	return LoadHFTokenizerJSONWithConfig(path, cfgPath)
}

// SiblingTokenizerConfigPath is the tokenizer_config.json that accompanies a tokenizer.json:
// dir/tokenizer_config.json for dir/tokenizer.json, and dir/NAME.tokenizer_config.json for
// dir/NAME.tokenizer.json (the spec directory's naming).
func SiblingTokenizerConfigPath(tokenizerJSONPath string) string {
	dir, base := filepath.Split(tokenizerJSONPath)
	lower := strings.ToLower(base)
	switch {
	case lower == "tokenizer.json":
		return filepath.Join(dir, "tokenizer_config.json")
	case strings.HasSuffix(lower, ".tokenizer.json"):
		return filepath.Join(dir, base[:len(base)-len(".tokenizer.json")]+".tokenizer_config.json")
	}
	return filepath.Join(dir, "tokenizer_config.json")
}

// hfAddedTokenConfig is one tokenizer_config.json added_tokens_decoder entry.
type hfAddedTokenConfig struct {
	Content string `json:"content"`
	Special bool   `json:"special"`
}

// LoadHFTokenizerJSONWithConfig is LoadHFTokenizerJSON with an explicit tokenizer_config.json
// (configPath "" for none). Transformers also registers the config's added_tokens_decoder entries;
// some repositories list added tokens only there (e.g. RedHatAI/Qwen3.5-9B-FP8-dynamic's seven
// audio tokens 248070-248076). An entry for an id the tokenizer.json does not define adds that
// token; an entry flagged special marks its id special. Contents tokenizer.json defines are kept.
func LoadHFTokenizerJSONWithConfig(path, configPath string) ([][]byte, map[uint32]bool, error) {
	var rawCfg []byte
	if strings.TrimSpace(configPath) != "" {
		var err error
		rawCfg, err = os.ReadFile(configPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read tokenizer_config.json %q: %w", configPath, err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read tokenizer.json %q: %w", path, err)
	}
	return parseHFTokenizerJSON(raw, path, rawCfg, configPath)
}

// parseHFTokenizerJSON is LoadHFTokenizerJSONWithConfig over bytes already read (rawCfg nil: no
// tokenizer_config.json); path and configPath only name them in errors.
func parseHFTokenizerJSON(raw []byte, path string, rawCfg []byte, configPath string) ([][]byte, map[uint32]bool, error) {
	var cfgAdded map[string]hfAddedTokenConfig
	if rawCfg != nil {
		var cfgDoc struct {
			AddedTokensDecoder map[string]hfAddedTokenConfig `json:"added_tokens_decoder"`
		}
		if err := json.Unmarshal(rawCfg, &cfgDoc); err != nil {
			return nil, nil, fmt.Errorf("parse tokenizer_config.json %q: %w", configPath, err)
		}
		cfgAdded = cfgDoc.AddedTokensDecoder
	}
	var doc struct {
		Model struct {
			Type  string            `json:"type"`
			Vocab map[string]uint32 `json:"vocab"`
		} `json:"model"`
		PreTokenizer struct {
			Type          string `json:"type"`
			PreTokenizers []struct {
				Type string `json:"type"`
			} `json:"pre_tokenizers"`
		} `json:"pre_tokenizer"`
		Decoder struct {
			Type     string `json:"type"`
			Decoders []struct {
				Type string `json:"type"`
			} `json:"decoders"`
		} `json:"decoder"`
		AddedTokens []struct {
			ID      uint32 `json:"id"`
			Content string `json:"content"`
			Special bool   `json:"special"`
		} `json:"added_tokens"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse tokenizer.json %q: %w", path, err)
	}
	var maxID uint32
	hasAny := false
	for _, id := range doc.Model.Vocab {
		if !hasAny || id > maxID {
			maxID = id
			hasAny = true
		}
	}
	for _, at := range doc.AddedTokens {
		if !hasAny || at.ID > maxID {
			maxID = at.ID
			hasAny = true
		}
	}
	cfgIDs := make(map[uint32]hfAddedTokenConfig, len(cfgAdded))
	for key, at := range cfgAdded {
		id, perr := strconv.ParseUint(strings.TrimSpace(key), 10, 32)
		if perr != nil || id > MaxTokenIDCountV1 {
			return nil, nil, fmt.Errorf("tokenizer_config.json %q: invalid added_tokens_decoder id %q", configPath, key)
		}
		cfgIDs[uint32(id)] = at
		if !hasAny || uint32(id) > maxID {
			maxID = uint32(id)
			hasAny = true
		}
	}
	if !hasAny || maxID > MaxTokenIDCountV1 {
		return nil, nil, fmt.Errorf("tokenizer.json %q has invalid max token id %d", path, maxID)
	}

	// ByteLevel (GPT-2 style) maps every byte to a printable rune and is undone with the GPT-2
	// table. ByteFallback is different: it belongs to SentencePiece vocabularies (Llama 2,
	// Mistral, Gemma), whose pieces are UTF-8 text with U+2581 for a space and whose only byte
	// tokens are the "<0xHH>" fallbacks; treating it as ByteLevel would leave U+2581 as three
	// bytes. The two are decided separately.
	isByteLevel := strings.EqualFold(doc.Decoder.Type, "ByteLevel") || strings.EqualFold(doc.PreTokenizer.Type, "ByteLevel")
	for _, d := range doc.Decoder.Decoders {
		if strings.EqualFold(d.Type, "ByteLevel") {
			isByteLevel = true
		}
	}
	for _, pt := range doc.PreTokenizer.PreTokenizers {
		if strings.EqualFold(pt.Type, "ByteLevel") {
			isByteLevel = true
		}
	}

	gpt2Map := buildGPT2RuneToByteMap()
	vocab := make([][]byte, int(maxID)+1)
	for tok, id := range doc.Model.Vocab {
		if isByteLevel {
			vocab[id] = decodeByteLevelToken(tok, gpt2Map)
		} else {
			vocab[id] = decodeSentencePieceToken(tok)
		}
	}
	specials := make(map[uint32]bool)
	defined := make(map[uint32]bool, len(doc.Model.Vocab)+len(doc.AddedTokens))
	for _, id := range doc.Model.Vocab {
		defined[id] = true
	}
	for _, at := range doc.AddedTokens {
		vocab[at.ID] = addedTokenBytes(at.Content, at.Special, isByteLevel)
		defined[at.ID] = true
		if at.Special {
			specials[at.ID] = true
		}
	}
	for id, at := range cfgIDs {
		if !defined[id] {
			vocab[id] = addedTokenBytes(at.Content, at.Special, isByteLevel)
		}
		if at.Special {
			specials[id] = true
		}
	}
	return vocab, specials, nil
}

// addedTokenBytes is what a detokenizer emits for an added token. Added tokens are stored as their
// literal text, but on a SentencePiece (non-ByteLevel) vocabulary the decoder's U+2581 -> space step
// also applies to the non-special ones: Gemma's "▁▁" (id 139) indentation tokens decode to two
// spaces. Special tokens are rendered verbatim.
func addedTokenBytes(content string, special, isByteLevel bool) []byte {
	if !isByteLevel && !special {
		return []byte(strings.ReplaceAll(content, "▁", " "))
	}
	return []byte(content)
}

// decodeSentencePieceToken is a SentencePiece piece's bytes: a "<0xHH>" byte-fallback token is
// that one raw byte; any other piece is its UTF-8 text with U+2581 (the space marker) as " ".
func decodeSentencePieceToken(tok string) []byte {
	if len(tok) == 6 && strings.HasPrefix(tok, "<0x") && strings.HasSuffix(tok, ">") {
		if v, err := strconv.ParseUint(tok[3:5], 16, 8); err == nil {
			return []byte{byte(v)}
		}
	}
	return []byte(strings.ReplaceAll(tok, "\u2581", " "))
}

func buildGPT2RuneToByteMap() map[rune]byte {
	inBase := make([]bool, 256)
	var bs []int
	var cs []int
	addRange := func(lo, hi int) {
		for b := lo; b <= hi; b++ {
			inBase[b] = true
			bs = append(bs, b)
			cs = append(cs, b)
		}
	}
	addRange(int('!'), int('~'))
	addRange(0xA1, 0xAC)
	addRange(0xAE, 0xFF)
	n := 0
	for b := 0; b < 256; b++ {
		if !inBase[b] {
			bs = append(bs, b)
			cs = append(cs, 256+n)
			n++
		}
	}
	out := make(map[rune]byte, 256)
	for i := range bs {
		out[rune(cs[i])] = byte(bs[i])
	}
	return out
}

func decodeByteLevelToken(tok string, gpt2Map map[rune]byte) []byte {
	// Support "<0xHH>" byte-fallback tokens too.
	if len(tok) == 6 && strings.HasPrefix(tok, "<0x") && strings.HasSuffix(tok, ">") {
		if v, err := strconv.ParseUint(tok[3:5], 16, 8); err == nil {
			return []byte{byte(v)}
		}
	}
	var out []byte
	for _, r := range tok {
		if b, ok := gpt2Map[r]; ok {
			out = append(out, b)
		} else {
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], r)
			out = append(out, buf[:n]...)
		}
	}
	return out
}

// AutoDetectSegmentSpec completes base with the deterministic marker detection Cortex and Nexus
// share when neither the profile spec nor the stream declares a parser: a raw output holding both
// "<think>" and "</think>" is split on those tags, and one holding both "<tool_call>" and
// "</tool_call>" uses qwen3_coder@1 when it carries "<function=", else hermes@1. Declared parsers
// are never overridden. Both sides call this on the same committed output bytes, so an honest
// Worker's segments and the Builder's recomputation agree by construction.
func AutoDetectSegmentSpec(raw []byte, base BillingTemplateSpecV1) BillingTemplateSpecV1 {
	spec := base
	if strings.TrimSpace(spec.ReasoningParser) == "" && !spec.StartsInReasoningBlock && len(spec.ReasoningOpenTag) == 0 &&
		bytes.Contains(raw, []byte("<think>")) && bytes.Contains(raw, []byte("</think>")) {
		spec.ReasoningOpenTag = []byte("<think>")
		spec.ReasoningCloseTag = []byte("</think>")
	}
	if strings.TrimSpace(spec.ToolCallParser) == "" && bytes.Contains(raw, []byte("<tool_call>")) && bytes.Contains(raw, []byte("</tool_call>")) {
		if bytes.Contains(raw, []byte("<function=")) {
			spec.ToolCallParser = "qwen3_coder@1"
		} else {
			spec.ToolCallParser = "hermes@1"
		}
	}
	return spec
}

// ApplySegmentParserSpec fills the parser fields base leaves unset from a stream-declared
// SegmentParserSpecV1; fields base sets (the Builder's own profile spec) win.
func ApplySegmentParserSpec(base BillingTemplateSpecV1, declared SegmentParserSpecV1) BillingTemplateSpecV1 {
	out := base
	if strings.TrimSpace(out.ReasoningParser) == "" && declared.ReasoningParser != "" {
		out.ReasoningParser = declared.ReasoningParser
	}
	if !out.StartsInReasoningBlock && declared.StartsInReasoningBlock {
		out.StartsInReasoningBlock = true
	}
	if len(out.ReasoningOpenTag) == 0 && declared.ReasoningOpenTag != "" {
		out.ReasoningOpenTag = []byte(declared.ReasoningOpenTag)
	}
	if len(out.ReasoningCloseTag) == 0 && declared.ReasoningCloseTag != "" {
		out.ReasoningCloseTag = []byte(declared.ReasoningCloseTag)
	}
	if strings.TrimSpace(out.ToolCallParser) == "" && declared.ToolCallParser != "" {
		out.ToolCallParser = declared.ToolCallParser
	}
	return out
}

// ExtractCanonicalTextSegments splits raw committed output into the three canonical segments
// with AutoDetectSegmentSpec(raw, base). When the split is not covered by the rules, the whole
// output is returned as visible text together with the uncovered reason.
func ExtractCanonicalTextSegments(raw []byte, base BillingTemplateSpecV1) (CanonicalTextSegmentsV1, BillingTemplateSpecV1, string) {
	spec := AutoDetectSegmentSpec(raw, base)
	seg, uncovered := SplitCanonicalTextSegments(raw, &spec)
	if uncovered != "" {
		return CanonicalTextSegmentsV1{VisibleUTF8: append([]byte(nil), raw...)}, spec, uncovered
	}
	return seg, spec, ""
}
