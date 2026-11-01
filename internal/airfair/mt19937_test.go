package airfair

import "testing"

func syntheticMT19937State(seed uint32) [mt19937Words]uint32 {
	var words [mt19937Words]uint32
	words[0] = seed
	for index := 1; index < len(words); index++ {
		previous := words[index-1]
		words[index] = 1812433253*(previous^(previous>>30)) + uint32(index)
	}
	return words
}

func twistSyntheticMT19937(words [mt19937Words]uint32) [mt19937Words]uint32 {
	state := airfairEntropyState{words: words}
	state.twist()
	return state.words
}

func TestTemperMT19937SyntheticControls(t *testing.T) {
	controls := [...]struct {
		input uint32
		want  uint32
	}{
		{input: 0, want: 0},
		{input: 0x12345678, want: 0x2b7e4a2d},
		{input: 0xdeadbeef, want: 0xe016575d},
		{input: 0xffffffff, want: 0x6fe01bf8},
	}
	for _, control := range controls {
		if got := temperMT19937(control.input); got != control.want {
			t.Fatalf("MT temper(%08x) = %08x, want %08x", control.input, got, control.want)
		}
	}
}

func TestAirFairEntropyTwistsBeforeEveryLaterWord(t *testing.T) {
	words := twistSyntheticMT19937(syntheticMT19937State(5489))
	state, err := newAirFairEntropyState(words)
	if err != nil {
		t.Fatal(err)
	}
	want := [...]uint32{0x5177a95e, 0x87160a9b, 0x53070d6e, 0xafac574a, 0xba186e84, 0xead688f9}
	for index, expected := range want {
		got, err := state.nextAt(599 + index)
		if err != nil {
			t.Fatal(err)
		}
		if got != expected {
			t.Fatalf("AirFair entropy word %d = %08x, want %08x", index, got, expected)
		}
	}
}

func TestAirFairEntropyTwistsAcrossSkippedSlots(t *testing.T) {
	words := twistSyntheticMT19937(syntheticMT19937State(5489))
	state, err := newAirFairEntropyState(words)
	if err != nil {
		t.Fatal(err)
	}
	controls := [...]struct {
		index int
		want  uint32
	}{
		{index: 599, want: 0x5177a95e},
		{index: 600, want: 0x87160a9b},
		{index: 8, want: 0xcf58acba},
	}
	for _, control := range controls {
		got, err := state.nextAt(control.index)
		if err != nil {
			t.Fatal(err)
		}
		if got != control.want {
			t.Fatalf("AirFair entropy slot %d = %08x, want %08x", control.index, got, control.want)
		}
	}
}

func TestAirFairEntropyRejectsInvalidState(t *testing.T) {
	if _, err := newAirFairEntropyState([mt19937Words]uint32{}); err == nil {
		t.Fatal("all-zero AirFair entropy state accepted")
	}
	words := syntheticMT19937State(1)
	state, err := newAirFairEntropyState(words)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.nextAt(mt19937Words); err == nil {
		t.Fatal("out-of-range AirFair entropy index accepted")
	}
	if _, err := state.nextAt(0); err != nil {
		t.Fatal(err)
	}
	if _, err := state.nextAt(0); err == nil {
		t.Fatal("non-advancing AirFair entropy index accepted")
	}
}
