package dispatch

import (
	"fmt"
	"math/big"
	"math/bits"
)

// weightScalePPM is the parts-per-million scale of every score and factor.
const weightScalePPM = uint64(1_000_000)

// StakeCapMultiplier is k_stake: weight rule 2 scores a bond against the
// reference bond StakeCapMultiplier * min_stake and caps it there.
const StakeCapMultiplier = uint64(3)

// CandidateWeightV2 is the weight rule 2 candidate weight. The Keeper and
// every dispatch Builder compute it from the same frozen snapshot facts and
// must agree bit for bit, so each step floors:
//
//	r      = min(floor(activeBond * 1e6 / (StakeCapMultiplier * minStake)), 1e6)
//	stake  = scoreFloor + floor((1e6 - scoreFloor) * r / 1e6)
//	mixed  = floor((stakeWeight * stake + performanceWeight * performance) / 1e6)
//	weight = floor(mixed * penaltyFactor / 1e6)
//
// Both products in r are taken at full width, so any uint64 bond and minimum
// stake are exact. A zero bond scores the floor. performance and
// penaltyFactor are the member's frozen values for the duty. The result must
// lie in 1..maximum; zero is an error, not an ineligible member.
func CandidateWeightV2(activeBond, minStake uint64, scoreFloor, performance, penaltyFactor, stakeWeight, performanceWeight, maximum uint32) (uint32, error) {
	if minStake == 0 || scoreFloor == 0 || uint64(scoreFloor) >= weightScalePPM ||
		performance == 0 || uint64(performance) > weightScalePPM ||
		penaltyFactor == 0 || uint64(penaltyFactor) > weightScalePPM ||
		uint64(stakeWeight)+uint64(performanceWeight) != weightScalePPM ||
		maximum == 0 || uint64(maximum) > weightScalePPM {
		return 0, fmt.Errorf("candidate weight v2 inputs are invalid")
	}
	ratio := stakeRatioPPM(activeBond, minStake)
	stake := uint64(scoreFloor) + (weightScalePPM-uint64(scoreFloor))*ratio/weightScalePPM
	mixed := (uint64(stakeWeight)*stake + uint64(performanceWeight)*uint64(performance)) / weightScalePPM
	weight := mixed * uint64(penaltyFactor) / weightScalePPM
	if weight == 0 || weight > uint64(maximum) {
		return 0, fmt.Errorf("candidate weight %d is outside 1..%d", weight, maximum)
	}
	return uint32(weight), nil
}

// stakeRatioPPM is min(floor(activeBond * 1e6 / (StakeCapMultiplier *
// minStake)), 1e6) with both products at full width.
func stakeRatioPPM(activeBond, minStake uint64) uint64 {
	referenceHigh, reference := bits.Mul64(minStake, StakeCapMultiplier)
	high, low := bits.Mul64(activeBond, weightScalePPM)
	if referenceHigh == 0 {
		if high >= reference {
			// The quotient would not fit 64 bits, so it is far above the cap.
			return weightScalePPM
		}
		quotient, _ := bits.Div64(high, low, reference)
		return min(quotient, weightScalePPM)
	}
	numerator := new(big.Int).Lsh(new(big.Int).SetUint64(high), 64)
	numerator.Or(numerator, new(big.Int).SetUint64(low))
	denominator := new(big.Int).Lsh(new(big.Int).SetUint64(referenceHigh), 64)
	denominator.Or(denominator, new(big.Int).SetUint64(reference))
	return min(numerator.Quo(numerator, denominator).Uint64(), weightScalePPM)
}
