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

func TestIOS16ContextDigestSyntheticControl(t *testing.T) {
	var blocks ios16ContextBlocks
	for blockIndex := range blocks {
		for index := range blocks[blockIndex] {
			blocks[blockIndex][index] = byte(17*blockIndex + 29*index + 3)
		}
	}
	want, err := hex.DecodeString("387e94ec797a75a676455dc7e74027c0")
	if err != nil {
		t.Fatal(err)
	}
	model := ios16ContextDigestModel()
	got := model.derive(blocks)
	if string(got[:]) != string(want) {
		t.Fatalf("context digest = %x, want %x", got, want)
	}
}

func TestIOS16ContextMessageSyntheticControl(t *testing.T) {
	var message ios16ContextMessage
	for index := range message {
		message[index] = byte(31*index + 9)
	}
	blocks := ios16ContextBlocksFromMessage(message)
	if blocks[3][63] != 0x39 {
		t.Fatalf("padding byte = %x", blocks[3][63])
	}
	if got := blocks[4][56:]; string(got) != string([]byte{0xf8, 0x07, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("length field = %x", got)
	}
	want, err := hex.DecodeString("05bf336c70dd61d290c58a2959439eac")
	if err != nil {
		t.Fatal(err)
	}
	model := ios16ContextDigestModel()
	got := model.deriveMessage(message)
	if string(got[:]) != string(want) {
		t.Fatalf("context message digest = %x, want %x", got, want)
	}
}

func TestMixIOS16ContextPrefixFinalSyntheticControl(t *testing.T) {
	var state state16Block
	for index := range state {
		state[index] = byte(13*index + 5)
	}
	want, err := hex.DecodeString("3e2461c3db1d2012c3ba020cc100eceb")
	if err != nil {
		t.Fatal(err)
	}
	got := mixIOS16ContextPrefixFinal(state)
	if string(got[:]) != string(want) {
		t.Fatalf("mixed context prefix = %x, want %x", got, want)
	}
}

func TestDeriveIOS16ContextPrefixSyntheticControl(t *testing.T) {
	var seed state16Block
	for index := range seed {
		seed[index] = byte(13*index + 5)
	}
	var stream ios16ContextPrefixStream
	for index := range stream {
		stream[index] = byte(17*index + 7)
	}
	want, err := hex.DecodeString("f6c089f1b87bcf43c74a3aa84a827654")
	if err != nil {
		t.Fatal(err)
	}
	got := deriveIOS16ContextPrefix(seed, stream)
	if string(got[:]) != string(want) {
		t.Fatalf("context prefix = %x, want %x", got, want)
	}
}
