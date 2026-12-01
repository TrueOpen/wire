package dispatch

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type nodeInventoryFixture struct {
	SigningVector struct {
		Name string `json:"name"`
	} `json:"signing_vector"`
	GPUUUID struct {
		Vectors []struct {
			Name   string `json:"name"`
			Input  string `json:"input"`
			Digest string `json:"digest_hex"`
		} `json:"vectors"`
		Rejects []string `json:"rejects"`
	} `json:"gpu_uuid"`
	Report struct {
		Digest string `json:"digest_hex"`
	} `json:"report"`
	Validation struct {
		MaxValidityBlocks uint64 `json:"max_validity_blocks"`
		Accept            string `json:"accept_protobuf_hex"`
		Rejects           []struct {
			Name          string `json:"name"`
			Protobuf      string `json:"protobuf_hex"`
			ErrorContains string `json:"error_contains"`
		} `json:"rejects"`
	} `json:"validation"`
}

func loadNodeInventoryFixture(t *testing.T) nodeInventoryFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "node_inventory_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc nodeInventoryFixture
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestGPUUUIDHashLowerCasesAndRefusesOtherText(t *testing.T) {
	doc := loadNodeInventoryFixture(t)
	for _, row := range doc.GPUUUID.Vectors {
		got, err := GPUUUIDHash(row.Input)
		if err != nil {
			t.Fatalf("%s: %v", row.Name, err)
		}
		if hex.EncodeToString(got[:]) != row.Digest {
			t.Fatalf("%s: uuid hash differs from the published vector", row.Name)
		}
	}
	for _, input := range doc.GPUUUID.Rejects {
		if _, err := GPUUUIDHash(input); err == nil {
			t.Fatalf("%q was hashed as a GPU UUID", input)
		}
	}
}

func TestNodeInventoryReportValidation(t *testing.T) {
	doc := loadNodeInventoryFixture(t)
	accept := hexBytes(t, doc.Validation.Accept)
	if err := ValidateNodeInventoryReport(accept, doc.Validation.MaxValidityBlocks); err != nil {
		t.Fatal(err)
	}
	var signed publishedVector
	for _, row := range published(t) {
		if row.Name == doc.SigningVector.Name {
			signed = row
		}
	}
	if signed.Protobuf != doc.Validation.Accept || signed.Digest != doc.Report.Digest {
		t.Fatal("the accepted report is not the published signing vector")
	}
	for _, row := range doc.Validation.Rejects {
		t.Run(row.Name, func(t *testing.T) {
			err := ValidateNodeInventoryReport(hexBytes(t, row.Protobuf), doc.Validation.MaxValidityBlocks)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), row.ErrorContains) {
				t.Fatalf("refused for another reason: %v", err)
			}
		})
	}
}
