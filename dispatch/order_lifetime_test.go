package dispatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPublishedOrderLifetimeBoundaries(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "order_lifetime_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Maximum uint64 `json:"maximum_protocol_blocks,string"`
		Cases   []struct {
			Name     string `json:"name"`
			Earliest uint64 `json:"earliest_submit_height,string"`
			Expiry   uint64 `json:"order_expire_height,string"`
			Maximum  uint64 `json:"max_order_lifetime_blocks,string"`
			Allowed  bool   `json:"allowed"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	if document.Maximum != MaxOrderLifetimeBlocksV1 || len(document.Cases) < 10 {
		t.Fatal("missing lifetime boundaries")
	}
	for _, row := range document.Cases {
		t.Run(row.Name, func(t *testing.T) {
			if err := ValidateOrderLifetime(row.Earliest, row.Expiry, row.Maximum); (err == nil) != row.Allowed {
				t.Fatal(err, row.Allowed)
			}
		})
	}
}

func TestProtocolWindowsKeepThePreviousProofGeneration(t *testing.T) {
	limits := ProtocolRotationWindowHardLimitsV1()
	interval, err := ServiceKeyRotationInterval(limits)
	if err != nil || interval != 14401 {
		t.Fatal(interval, err)
	}
	retention, err := PoolBodyRetentionBlocks(limits)
	if err != nil || retention != interval || retention <= MaxOrderLifetimeBlocksV1 {
		t.Fatal(retention, interval, err)
	}
	for _, row := range []struct {
		height, evidence uint64
		allowed          bool
	}{{24400, 0, false}, {24401, 0, true}, {24401, 1, false}} {
		allowed, err := CanRegisterServiceKeyRotation(row.height, 10000, row.evidence, limits)
		if err != nil || allowed != row.allowed {
			t.Fatal(row, allowed, err)
		}
	}
	// Node refuses a dispatch record retention that does not exceed this sum,
	// and running networks have 28800 in their stored parameters.
	if sum := limits.DispatchCompensationClaimWindowBlocks + limits.DispatchCompensationRebuttalBlocks +
		limits.DispatchChallengeWindowBlocks + limits.DispatchChallengeResponseBlocks; sum >= 28800 {
		t.Fatal("the proof windows outgrow the deployed record retention", sum)
	}
	limits.RecordDeadlineBlocks = 1
	if ProtocolRotationWindowHardLimitsV1().RecordDeadlineBlocks != 900 {
		t.Fatal("caller mutation changed protocol limits")
	}
}
