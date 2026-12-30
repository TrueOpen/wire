package verifycustody

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const actionDomain = "TRUEOPEN_CUSTODY_ACTION_V1"

type hashField struct {
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	Value   any         `json:"value"`
	UTF8    string      `json:"utf8"`
	Hex     string      `json:"hex"`
	Present bool        `json:"present"`
	Fields  []hashField `json:"fields"`
}

func frame(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(part)))
		out = append(out, part...)
	}
	return out
}

func (f hashField) encode(t *testing.T) []byte {
	t.Helper()
	number := func() uint64 {
		value, err := f.Value.(json.Number).Int64()
		if err != nil || value < 0 {
			t.Fatalf("%s: %v", f.Name, f.Value)
		}
		return uint64(value)
	}
	switch f.Type {
	case "string":
		return []byte(f.UTF8)
	case "address":
		raw, err := hex.DecodeString(f.Hex)
		if err != nil || len(raw) != 20 {
			t.Fatalf("%s is not a raw 20-byte address", f.Name)
		}
		return raw
	case "uint32", "enum":
		return binary.BigEndian.AppendUint32(nil, uint32(number()))
	case "uint64":
		return binary.BigEndian.AppendUint64(nil, number())
	case "bool":
		if f.Value.(bool) {
			return []byte{1}
		}
		return []byte{0}
	case "optional":
		if !f.Present {
			return []byte{0}
		}
		return append([]byte{1}, frame(f.Fields[0].encode(t))...)
	case "frame":
		parts := make([][]byte, len(f.Fields))
		for i, field := range f.Fields {
			parts[i] = field.encode(t)
		}
		return frame(parts...)
	}
	t.Fatalf("%s has unknown type %s", f.Name, f.Type)
	return nil
}

// contentFields maps the content message of each action kind, by the oneof of
// CustodyAction, to its field names. The oneof number of a content is its kind.
func contentFields(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(imagePath)
	if os.IsNotExist(err) {
		t.Skip("build/image.json is not built")
	}
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		File []struct {
			Package     string `json:"package"`
			MessageType []struct {
				Name  string `json:"name"`
				Field []struct {
					Name     string `json:"name"`
					Number   int    `json:"number"`
					TypeName string `json:"typeName"`
				} `json:"field"`
			} `json:"messageType"`
		} `json:"file"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	messages, kinds := map[string][]string{}, map[string]string{}
	for _, file := range doc.File {
		if file.Package != "custody.v1" {
			continue
		}
		for _, message := range file.MessageType {
			for i, field := range message.Field {
				if i > 0 && field.Number <= message.Field[i-1].Number {
					t.Fatalf("%s is not declared in field-number order", message.Name)
				}
				messages[message.Name] = append(messages[message.Name], field.Name)
				if message.Name == "CustodyAction" {
					kinds[fmt.Sprintf("kind=%d", field.Number)] = strings.TrimPrefix(field.TypeName, ".custody.v1.")
				}
			}
		}
	}
	out := map[string][]string{}
	for key, name := range kinds {
		out[key] = messages[name]
	}
	return out
}

// TestActionHash recomputes every action hash, and requires the registry, the
// proto contents and the vectors to name the same fields for every kind.
func TestActionHash(t *testing.T) {
	decode := func(path string, into any) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(into); err != nil {
			t.Fatal(err)
		}
	}
	var registry struct {
		Domains []struct {
			Domain   string   `json:"domain"`
			Fields   []string `json:"fields"`
			Variants []struct {
				Key    string   `json:"key"`
				Fields []string `json:"fields"`
			} `json:"variants"`
		} `json:"domains"`
	}
	decode("../../registry/v1/domains.json", &registry)
	var head []string
	variants := map[string][]string{}
	for _, domain := range registry.Domains {
		if domain.Domain == actionDomain {
			head = domain.Fields
			for _, variant := range domain.Variants {
				variants[variant.Key] = variant.Fields
			}
		}
	}
	if want := contentFields(t); !reflect.DeepEqual(variants, want) {
		t.Fatalf("registry variants %v differ from the proto contents %v", variants, want)
	}

	var doc struct {
		Domain string `json:"domain"`
		Cases  []struct {
			Name     string      `json:"name"`
			Fields   []hashField `json:"fields"`
			Preimage string      `json:"preimage_hex"`
			Hash     string      `json:"action_hash"`
		} `json:"cases"`
	}
	decode(filepath.Join(checkedPackages[0].fixtures, "action_hash_v1.json"), &doc)
	covered, hashes := map[string]bool{}, map[string]string{}
	for _, row := range doc.Cases {
		parts, names := [][]byte{[]byte(doc.Domain)}, []string{}
		for _, field := range row.Fields {
			parts = append(parts, field.encode(t))
			names = append(names, field.Name)
		}
		key := fmt.Sprintf("kind=%v", row.Fields[len(head)-1].Value)
		covered[key] = true
		if want := append(append([]string{}, head...), variants[key]...); !reflect.DeepEqual(names, want) {
			t.Errorf("%s has fields %v, want %v", row.Name, names, want)
		}
		preimage := frame(parts...)
		sum := sha256.Sum256(preimage)
		if hex.EncodeToString(preimage) != row.Preimage || hex.EncodeToString(sum[:]) != row.Hash {
			t.Errorf("%s: hash mismatch", row.Name)
		}
		hashes[row.Name] = row.Hash
	}
	if doc.Domain != actionDomain || len(covered) != len(variants) {
		t.Errorf("vectors of %s cover %v", doc.Domain, covered)
	}
	for _, row := range loadVectors(t, checkedPackages[0].fixtures) {
		if row.Name == "approve" {
			value := row.Message["msg0"].(map[string]any)["value"].(map[string]any)
			if value["action_hash"] != hashes["transfer"] {
				t.Error("the approve wallet vector does not approve the transfer case")
			}
		}
	}
}
