package airfair

import "fmt"

const (
	mt19937Words       = 624
	mt19937Middle      = 397
	mt19937UpperMask   = uint32(0x80000000)
	mt19937LowerMask   = uint32(0x7fffffff)
	mt19937Matrix      = uint32(0x9908b0df)
	mt19937TemperMaskB = uint32(0x9d2c5680)
	mt19937TemperMaskC = uint32(0xefc60000)
)

// airfairEntropyState applies the standard MT19937 twist before every word
// after the first, rather than once per 624 outputs. The native producer uses
// this exact cadence over a retained, already-initialized state image. Slot
// selection belongs to the caller's payload stage and is explicit.
type airfairEntropyState struct {
	words   [mt19937Words]uint32
	index   int
	started bool
}

func newAirFairEntropyState(words [mt19937Words]uint32) (*airfairEntropyState, error) {
	nonzero := false
	for _, word := range words {
		nonzero = nonzero || word != 0
	}
	if !nonzero {
		return nil, fmt.Errorf("AirFair entropy state is all zero")
	}
	return &airfairEntropyState{words: words}, nil
}

func (state *airfairEntropyState) nextAt(index int) (uint32, error) {
	if index < 0 || index >= len(state.words) {
		return 0, fmt.Errorf("AirFair entropy index %d is outside 0..%d", index, len(state.words)-1)
	}
	if state.started {
		distance := (index - state.index + len(state.words)) % len(state.words)
		if distance == 0 {
			return 0, fmt.Errorf("AirFair entropy index %d did not advance", index)
		}
		for range distance {
			state.twist()
		}
	} else {
		state.started = true
	}
	state.index = index
	return temperMT19937(state.words[index]), nil
}

func (state *airfairEntropyState) twist() {
	for index := range state.words {
		value := (state.words[index] & mt19937UpperMask) |
			(state.words[(index+1)%len(state.words)] & mt19937LowerMask)
		next := state.words[(index+mt19937Middle)%len(state.words)] ^ value>>1
		if value&1 != 0 {
			next ^= mt19937Matrix
		}
		state.words[index] = next
	}
}

// temperMT19937 is the exact four-step word tempering used by both native
// nonzero-byte producers.
func temperMT19937(value uint32) uint32 {
	value ^= value >> 11
	value ^= value << 7 & mt19937TemperMaskB
	value ^= value << 15 & mt19937TemperMaskC
	value ^= value >> 18
	return value
}
