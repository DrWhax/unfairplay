package airfair

import (
	"encoding/hex"
	"testing"
)

func TestIOS16ContextCompressorSyntheticControl(t *testing.T) {
	var state state16Block
	for index := range state {
		state[index] = byte(13*index + 7)
	}
	var block contextBlock
	for index := range block {
		block[index] = byte(29*index + 11)
	}
	want, err := hex.DecodeString("6a2f4048b3815ed22f59aac31583bd01")
	if err != nil {
		t.Fatal(err)
	}
	compressor := ios16ContextCompressor()
	got := compressor.compress(state, block)
	if string(got[:]) != string(want) {
		t.Fatalf("context state = %x, want %x", got, want)
	}
}

func TestContextWordPermutationCyclesDuplicatesInOrder(t *testing.T) {
	compressor := contextCompressor{}
	compressor.permutationMasks = [4]uint32{0, 0, 0, 0}
	var words [16]uint32
	for index := range words {
		words[index] = uint32(index)
	}
	compressor.permuteWords(&words, 0, 0, 0, 0)
	// Indices are [7,8,9,1,6,8,5,2]; index 8 occurs twice and must retain
	// the native sequential-cycle semantics rather than set semantics.
	want := [16]uint32{0, 6, 7, 3, 4, 2, 9, 8, 5, 1, 10, 11, 12, 13, 14, 15}
	if words != want {
		t.Fatalf("permuted words = %v, want %v", words, want)
	}
}
