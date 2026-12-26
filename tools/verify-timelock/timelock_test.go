// Package verifytimelock holds the contract checks of timelock.v1. They run on the
// descriptor image that CI builds before the tool tests, and are skipped when it
// is absent.
package verifytimelock

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

const imagePath = "../../build/image.json"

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
	checked := 0
	for _, file := range files {
		if file.Package != "timelock.v1" {
			continue
		}
		checked++
		for _, dependency := range file.Dependency {
			for _, foreign := range []string{"hub/", "task/", "shield/", "nexus/", "cortex/", "emission/", "stakebook/", "timelock/", "custody/"} {
				if foreign != "timelock/" && strings.HasPrefix(dependency, foreign) {
					t.Errorf("%s imports %s; timelock.v1 may only import shared.v1", file.Name, dependency)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no timelock.v1 file in the image")
	}
}

// TestMsgContract requires the amino name every signing path reads, and that
// governance is the only signer.
func TestMsgContract(t *testing.T) {
	checked := 0
	for _, file := range loadImage(t).File {
		if file.Package != "timelock.v1" {
			continue
		}
		for _, message := range file.MessageType {
			if !strings.HasPrefix(message.Name, "Msg") || strings.HasSuffix(message.Name, "Response") {
				continue
			}
			checked++
			if want := "trueopen/x/timelock/" + message.Name; message.Options.Amino != want {
				t.Errorf("%s has amino.name %q, want %q", message.Name, message.Options.Amino, want)
			}
			if len(message.Options.Signer) != 1 || message.Options.Signer[0] != "authority" {
				t.Errorf("%s has signers %v, want authority", message.Name, message.Options.Signer)
			}
		}
	}
	if checked != 3 {
		t.Fatalf("checked %d messages, want 3", checked)
	}
}
