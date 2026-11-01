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

func TestMT19937ReferenceVector(t *testing.T) {
	state, err := newMT19937State(syntheticMT19937State(5489), mt19937Words)
	if err != nil {
		t.Fatal(err)
	}
	want := [...]uint32{
		3499211612, 581869302, 3890346734, 3586334585, 545404204,
		4161255391, 3922919429, 949333985, 2715962298, 1323567403,
	}
	for index, expected := range want {
		if got := state.next(); got != expected {
			t.Fatalf("MT19937 word %d = %d, want %d", index, got, expected)
		}
	}
}

func TestMT19937RejectsInvalidState(t *testing.T) {
	if _, err := newMT19937State([mt19937Words]uint32{}, 0); err == nil {
		t.Fatal("all-zero MT19937 state accepted")
	}
	words := syntheticMT19937State(1)
	if _, err := newMT19937State(words, mt19937Words+1); err == nil {
		t.Fatal("out-of-range MT19937 index accepted")
	}
}
