// Package verifycustody holds the contract checks of custody.v1 and of issuance.v1,
// whose coins the issuer's custody account creates. They run on the
// descriptor image that CI builds before the tool tests, and are skipped when it
// is absent.
package verifycustody

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/TrueOpen/wire/tools/internal/eip712"
)

const imagePath = "../../build/image.json"

// checkedPackages are the proto packages and where their vectors are.
var checkedPackages = []struct{ name, module, fixtures string }{
	{"custody.v1", "custody", "../../testdata/custody/v1"},
	{"issuance.v1", "issuance", "../../testdata/issuance/v1"},
}

type image struct {
	File []struct {
		Name        string   `json:"name"`
		Package     string   `json:"package"`
		Dependency  []string `json:"dependency"`
		MessageType []struct {
			Name      string            `json:"name"`
			OneofDecl []json.RawMessage `json:"oneofDecl"`
			Field     []struct {
				Name     string `json:"name"`
				TypeName string `json:"typeName"`
				Type     string `json:"type"`
			} `json:"field"`
			Options struct {
				Amino  string   `json:"[amino.name]"`
				Signer []string `json:"[cosmos.msg.v1.signer]"`
			} `json:"options"`
		} `json:"messageType"`
		Service []struct {
			Name   string `json:"name"`
			Method []struct {
				InputType string `json:"inputType"`
			} `json:"method"`
		} `json:"service"`
	} `json:"file"`
}

func loadImage(t *testing.T) image {
	t.Helper()
	raw, err := os.ReadFile(imagePath)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build/image.json is not built")
	}
	if err != nil {
		t.Fatal(err)
	}
	var out image
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestImportDirection(t *testing.T) {
	files := loadImage(t).File
	for _, pkg := range checkedPackages {
		checked := 0
		for _, file := range files {
			if file.Package != pkg.name {
				continue
			}
			checked++
			for _, dependency := range file.Dependency {
				for _, foreign := range []string{"hub/", "task/", "shield/", "nexus/", "cortex/", "emission/", "stakebook/", "timelock/", "custody/", "issuance/"} {
					if foreign != pkg.module+"/" && strings.HasPrefix(dependency, foreign) {
						t.Errorf("%s imports %s; %s may only import shared.v1", file.Name, dependency, pkg.name)
					}
				}
			}
		}
		if checked == 0 {
			t.Fatalf("no %s file in the image", pkg.name)
		}
	}
}

type vector struct {
	Name          string         `json:"name"`
	MessageType   string         `json:"message_type"`
	SignDoc       string         `json:"canonical_amino_json"`
	SHA256        string         `json:"sha256"`
	EncodeType    string         `json:"encode_type"`
	Message       map[string]any `json:"message"`
	Separator     string         `json:"domain_separator"`
	HashStruct    string         `json:"hash_struct"`
	SigningDigest string         `json:"signing_digest"`
	Signature     string         `json:"signature_65"`
	Address       string         `json:"recovered_address"`
	Domain        struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		ChainID  string `json:"chain_id"`
		Contract string `json:"verifying_contract"`
		Salt     string `json:"salt"`
	} `json:"domain"`
}

func loadVectors(t *testing.T, dir string) []vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "wallet_messages_amino_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var doc struct {
		Cases []vector `json:"cases"`
	}
	if err := decoder.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no wallet vector")
	}
	return doc.Cases
}

// TestMsgContract requires every message to have its amino name and one signer,
// and every message a wallet signs to be flat and to have a vector.
func TestMsgContract(t *testing.T) {
	for _, pkg := range checkedPackages {
		covered := map[string]bool{}
		for _, row := range loadVectors(t, pkg.fixtures) {
			covered[row.MessageType] = true
		}
		checked := 0
		for _, file := range loadImage(t).File {
			if file.Package != pkg.name {
				continue
			}
			for _, message := range file.MessageType {
				if !strings.HasPrefix(message.Name, "Msg") || strings.HasSuffix(message.Name, "Response") {
					continue
				}
				checked++
				if want := "trueopen/x/" + pkg.module + "/" + message.Name; message.Options.Amino != want {
					t.Errorf("%s has amino.name %q, want %q", message.Name, message.Options.Amino, want)
				}
				if len(message.Options.Signer) != 1 {
					t.Errorf("%s has signers %v, want one", message.Name, message.Options.Signer)
					continue
				}
				if message.Options.Signer[0] == "authority" {
					continue
				}
				if !covered["/"+pkg.name+"."+message.Name] {
					t.Errorf("%s is signed by a wallet and has no vector", message.Name)
				}
				if len(message.OneofDecl) != 0 {
					t.Errorf("%s is signed by a wallet and has a oneof", message.Name)
				}
				for _, field := range message.Field {
					if field.Type == "TYPE_MESSAGE" && field.TypeName != ".shared.v1.Amount" {
						t.Errorf("%s.%s nests %s; a wallet message is flat", message.Name, field.Name, field.TypeName)
					}
				}
			}
		}
		if checked == 0 {
			t.Fatalf("no %s message in the image", pkg.name)
		}
	}
}

func TestFixtureManifest(t *testing.T) {
	for _, pkg := range checkedPackages {
		raw, err := os.ReadFile(filepath.Join(pkg.fixtures, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var manifest struct {
			Files []struct {
				Path   string `json:"path"`
				Bytes  int    `json:"bytes"`
				SHA256 string `json:"sha256"`
			} `json:"files"`
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		listed := map[string]bool{"manifest.json": true}
		for _, file := range manifest.Files {
			listed[file.Path] = true
			content, err := os.ReadFile(filepath.Join(pkg.fixtures, file.Path))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(content)
			if len(content) != file.Bytes || hex.EncodeToString(sum[:]) != file.SHA256 {
				t.Errorf("%s of %s differs from the manifest", file.Path, pkg.name)
			}
		}
		entries, err := os.ReadDir(pkg.fixtures)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !listed[entry.Name()] {
				t.Errorf("%s is not in the manifest", entry.Name())
			}
		}
	}
}

// TestWalletVectors recomputes every vector without the libraries that produced
// it.
func TestWalletVectors(t *testing.T) {
	for _, pkg := range checkedPackages {
		for _, row := range loadVectors(t, pkg.fixtures) {
			t.Run(pkg.module+"/"+row.Name, func(t *testing.T) {
				decoder := json.NewDecoder(strings.NewReader(row.SignDoc))
				decoder.UseNumber()
				var doc map[string]any
				if err := decoder.Decode(&doc); err != nil {
					t.Fatal(err)
				}
				canonical, err := json.Marshal(doc)
				if err != nil || string(canonical) != row.SignDoc {
					t.Fatal("the sign doc is not sorted compact JSON")
				}
				if sum := sha256.Sum256(canonical); hex.EncodeToString(sum[:]) != row.SHA256 {
					t.Fatal("sign doc checksum mismatch")
				}
				messages := doc["msgs"].([]any)
				if len(messages) != 1 {
					t.Fatal("a wallet transaction carries one message")
				}
				if name := messages[0].(map[string]any)["type"]; name != "trueopen/x/"+pkg.module+"/"+strings.TrimPrefix(row.MessageType, "/"+pkg.name+".") {
					t.Fatalf("sign doc names %v", name)
				}
				delete(doc, "msgs")
				doc["msg0"] = messages[0]
				if !reflect.DeepEqual(doc, row.Message) {
					t.Fatal("the typed message is not the projection of the sign doc")
				}
				primary, types, err := eip712.ParseEncodeType(row.EncodeType)
				if err != nil {
					t.Fatal(err)
				}
				domain := row.Domain
				separator, err := (eip712.Domain{Name: domain.Name, Version: domain.Version, ChainID: domain.ChainID, VerifyingContract: &domain.Contract, Salt: &domain.Salt}).Separator()
				if err != nil {
					t.Fatal(err)
				}
				hash := hashStruct(t, types, primary, doc)
				digest := eip712.SigningDigest(separator, hash)
				if hex.EncodeToString(separator[:]) != row.Separator || hex.EncodeToString(hash[:]) != row.HashStruct || hex.EncodeToString(digest[:]) != row.SigningDigest {
					t.Fatal("EIP-712 digest mismatch")
				}
				signature, err := hex.DecodeString(row.Signature)
				if err != nil {
					t.Fatal(err)
				}
				address, err := eip712.Recover(digest, signature)
				if err != nil || hex.EncodeToString(address[:]) != row.Address {
					t.Fatal("signature mismatch")
				}
			})
		}
	}
}

// hashStruct covers the types the sign doc projection produces: string, bool,
// int64 (every JSON number), structs and arrays of them.
func hashStruct(t *testing.T, types eip712.Types, name string, value map[string]any) [32]byte {
	t.Helper()
	if len(value) != len(types[name]) {
		t.Fatalf("%s has %d members, the value has %d", name, len(types[name]), len(value))
	}
	typeHash := types.TypeHash(name)
	encoded := append([]byte(nil), typeHash[:]...)
	for _, field := range types[name] {
		word := encodeValue(t, types, field.Type, value[field.Name])
		encoded = append(encoded, word[:]...)
	}
	return eip712.Keccak256(encoded)
}

func encodeValue(t *testing.T, types eip712.Types, kind string, value any) (word [32]byte) {
	t.Helper()
	if element, isArray := strings.CutSuffix(kind, "[]"); isArray {
		var encoded []byte
		for _, item := range value.([]any) {
			part := encodeValue(t, types, element, item)
			encoded = append(encoded, part[:]...)
		}
		return eip712.Keccak256(encoded)
	}
	switch kind {
	case "string":
		return eip712.Keccak256([]byte(value.(string)))
	case "bool":
		if value.(bool) {
			word[31] = 1
		}
		return word
	case "int64":
		number, err := value.(json.Number).Int64()
		if err != nil || number < 0 {
			t.Fatalf("%v is not a non-negative int64", value)
		}
		binary.BigEndian.PutUint64(word[24:], uint64(number))
		return word
	}
	if _, isStruct := types[kind]; !isStruct {
		t.Fatalf("unknown type %s", kind)
	}
	return hashStruct(t, types, kind, value.(map[string]any))
}
