package verifytimelock

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type preimageField struct {
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	UTF8   string          `json:"utf8"`
	Value  uint64          `json:"value"`
	Fields []preimageField `json:"fields"`
}

func framed(t *testing.T, parts ...[]byte) []byte {
	t.Helper()
	var out []byte
	for _, part := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(part)))
		out = append(out, part...)
	}
	return out
}

func (f preimageField) encode(t *testing.T) []byte {
	t.Helper()
	switch f.Type {
	case "string":
		return []byte(f.UTF8)
	case "uint32":
		return binary.BigEndian.AppendUint32(nil, uint32(f.Value))
	case "uint64":
		return binary.BigEndian.AppendUint64(nil, f.Value)
	case "frame":
		parts := make([][]byte, len(f.Fields))
		for i, field := range f.Fields {
			parts[i] = field.encode(t)
		}
		return framed(t, parts...)
	}
	t.Fatalf("%s has the unknown type %q", f.Name, f.Type)
	return nil
}

// TestEmergencyDigests recomputes the digests and requires the registry to name the
// same fields.
func TestEmergencyDigests(t *testing.T) {
	raw, err := os.ReadFile("../../registry/v1/domains.json")
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Domains []struct {
			Domain string   `json:"domain"`
			Fields []string `json:"fields"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	fields := map[string][]string{}
	for _, row := range registry.Domains {
		if strings.HasPrefix(row.Domain, "TRUEOPEN_EMERGENCY_") {
			fields[row.Domain] = row.Fields
		}
	}
	if raw, err = os.ReadFile(filepath.Join(fixtureDir, "emergency_upgrade_v1.json")); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name     string          `json:"name"`
			Domain   string          `json:"domain"`
			Fields   []preimageField `json:"fields"`
			Preimage string          `json:"preimage_hex"`
			Digest   string          `json:"digest"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, row := range doc.Cases {
		covered[row.Domain] = true
		names, parts := []string{}, [][]byte{[]byte(row.Domain)}
		for _, field := range row.Fields {
			names, parts = append(names, field.Name), append(parts, field.encode(t))
		}
		if !reflect.DeepEqual(names, fields[row.Domain]) {
			t.Errorf("%s has fields %v, the registry %v", row.Name, names, fields[row.Domain])
		}
		preimage := framed(t, parts...)
		sum := sha256.Sum256(preimage)
		if hex.EncodeToString(preimage) != row.Preimage || hex.EncodeToString(sum[:]) != row.Digest {
			t.Errorf("%s: digest mismatch", row.Name)
		}
	}
	if len(fields) != 2 || len(covered) != 2 {
		t.Errorf("covered %v of %v", covered, fields)
	}
}
