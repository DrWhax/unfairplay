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

// mt19937State is the semantic word generator recovered at both native
// nonzero-byte producers. Its context-specific state initialization remains a
// separate boundary, so construction requires all 624 words and their index.
type mt19937State struct {
	words [mt19937Words]uint32
	index int
}

func newMT19937State(words [mt19937Words]uint32, index int) (*mt19937State, error) {
	if index < 0 || index > len(words) {
		return nil, fmt.Errorf("AirFair MT19937 index %d is outside 0..%d", index, len(words))
	}
	nonzero := false
	for _, word := range words {
		nonzero = nonzero || word != 0
	}
	if !nonzero {
		return nil, fmt.Errorf("AirFair MT19937 state is all zero")
	}
	return &mt19937State{words: words, index: index}, nil
}

func (state *mt19937State) next() uint32 {
	if state.index == len(state.words) {
		state.twist()
	}
	value := state.words[state.index]
	state.index++
	return temperMT19937(value)
}

func (state *mt19937State) twist() {
	for index := range state.words {
		value := (state.words[index] & mt19937UpperMask) |
			(state.words[(index+1)%len(state.words)] & mt19937LowerMask)
		next := state.words[(index+mt19937Middle)%len(state.words)] ^ value>>1
		if value&1 != 0 {
			next ^= mt19937Matrix
		}
		state.words[index] = next
	}
	state.index = 0
}

func temperMT19937(value uint32) uint32 {
	value ^= value >> 11
	value ^= value << 7 & mt19937TemperMaskB
	value ^= value << 15 & mt19937TemperMaskC
	value ^= value >> 18
	return value
}
