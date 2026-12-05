package dispatch

import (
	"errors"
	"reflect"
	"testing"
)

func TestPartitionOrder_GroupsStably(t *testing.T) {
	classes := map[uint32]uint8{1: 0, 2: 1, 3: 0, 4: 1, 5: 0}
	classOf := func(slot uint32) (uint8, error) { return classes[slot], nil }
	tests := []struct {
		name  string
		order []uint32
		want  []uint32
	}{
		{name: "empty", order: nil, want: []uint32{}},
		{name: "all bonded", order: []uint32{5, 1, 3}, want: []uint32{5, 1, 3}},
		{name: "all without bond", order: []uint32{4, 2}, want: []uint32{4, 2}},
		{name: "mixed keeps relative order", order: []uint32{2, 5, 4, 1, 3}, want: []uint32{5, 1, 3, 2, 4}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := append([]uint32(nil), tc.order...)
			got, err := PartitionOrder(input, classOf)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if !reflect.DeepEqual(input, append([]uint32(nil), tc.order...)) {
				t.Fatal("partition mutated its input")
			}
		})
	}
}

func TestPartitionOrder_RejectsInvalidClass(t *testing.T) {
	tests := []struct {
		name    string
		classOf func(uint32) (uint8, error)
	}{
		{name: "unknown class", classOf: func(uint32) (uint8, error) { return 2, nil }},
		{name: "class lookup fails", classOf: func(uint32) (uint8, error) { return 0, errors.New("slot not in pool") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PartitionOrder([]uint32{1}, tc.classOf); err == nil {
				t.Fatal("invalid class accepted")
			}
		})
	}
}

func TestPartitionOrder_AfterDrawKeepsEachClassInDrawOrder(t *testing.T) {
	pool := []WeightedMember{{1, 4}, {2, 1}, {3, 9}, {4, 2}, {5, 6}}
	bonded := map[uint32]bool{1: true, 3: true, 4: true}
	var random [32]byte
	random[5] = 9
	order, err := DrawOrder("testnet", random, pool, 64)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PartitionOrder(order, func(slot uint32) (uint8, error) {
		if bonded[slot] {
			return 0, nil
		}
		return 1, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var wantBonded, wantOther []uint32
	for _, slot := range order {
		if bonded[slot] {
			wantBonded = append(wantBonded, slot)
		} else {
			wantOther = append(wantOther, slot)
		}
	}
	if !reflect.DeepEqual(got, append(wantBonded, wantOther...)) {
		t.Fatalf("got %v from draw %v", got, order)
	}
}
