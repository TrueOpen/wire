package dispatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func dispatchFixture(t *testing.T, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "v1", "task", "dispatch_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedCandidateWeightV2(t *testing.T) {
	var doc struct {
		Weight struct {
			Multiplier uint64 `json:"stake_cap_multiplier"`
			Cases      []struct {
				Name              string `json:"name"`
				ActiveBond        uint64 `json:"active_bond"`
				MinStake          uint64 `json:"min_stake"`
				ScoreFloor        uint32 `json:"score_floor_ppm"`
				Performance       uint32 `json:"performance_ppm"`
				PenaltyFactor     uint32 `json:"penalty_factor_ppm"`
				StakeWeight       uint32 `json:"stake_weight_ppm"`
				PerformanceWeight uint32 `json:"performance_weight_ppm"`
				Maximum           uint32 `json:"maximum_ppm"`
				Weight            uint32 `json:"weight"`
				Error             bool   `json:"error"`
			} `json:"cases"`
		} `json:"candidate_weight_v2"`
	}
	dispatchFixture(t, &doc)
	if doc.Weight.Multiplier != StakeCapMultiplier || len(doc.Weight.Cases) == 0 {
		t.Fatal("candidate_weight_v2 vectors are missing or use another stake cap multiplier")
	}
	for _, tc := range doc.Weight.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := CandidateWeightV2(tc.ActiveBond, tc.MinStake, tc.ScoreFloor, tc.Performance, tc.PenaltyFactor, tc.StakeWeight, tc.PerformanceWeight, tc.Maximum)
			if tc.Error {
				if err == nil {
					t.Fatalf("got weight %d, want an error", got)
				}
				return
			}
			if err != nil || got != tc.Weight {
				t.Fatalf("got %d, %v; want %d", got, err, tc.Weight)
			}
		})
	}
}

func TestPublishedPartitionedOrder(t *testing.T) {
	var doc struct {
		Order struct {
			ChainID    string `json:"chain_id"`
			Randomness string `json:"randomness"`
			Attempts   uint32 `json:"max_attempts"`
			Members    []struct {
				Slot   uint32 `json:"slot"`
				Weight uint64 `json:"weight"`
				Staked bool   `json:"staked"`
			} `json:"members"`
			Order       []uint32 `json:"order"`
			Partitioned []uint32 `json:"partitioned_order"`
		} `json:"partitioned_weighted_order"`
	}
	dispatchFixture(t, &doc)
	pool := make([]WeightedMember, len(doc.Order.Members))
	staked := map[uint32]bool{}
	for i, m := range doc.Order.Members {
		pool[i] = WeightedMember{Slot: m.Slot, Weight: m.Weight}
		staked[m.Slot] = m.Staked
	}
	var random [32]byte
	copy(random[:], hexBytes(t, doc.Order.Randomness))
	order, err := DrawOrder(doc.Order.ChainID, random, pool, doc.Order.Attempts)
	if err != nil || !reflect.DeepEqual(order, doc.Order.Order) {
		t.Fatalf("draw %v, %v; want %v", order, err, doc.Order.Order)
	}
	got, err := PartitionOrder(order, func(slot uint32) (uint8, error) {
		if staked[slot] {
			return 0, nil
		}
		return 1, nil
	})
	if err != nil || !reflect.DeepEqual(got, doc.Order.Partitioned) {
		t.Fatalf("partition %v, %v; want %v", got, err, doc.Order.Partitioned)
	}
}
