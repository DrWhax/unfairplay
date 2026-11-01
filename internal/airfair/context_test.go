package airfair

import (
	"crypto/sha256"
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

func TestEncodeIOS16ContextSourceSyntheticControl(t *testing.T) {
	var source ios16ContextSource
	for index := range source {
		source[index] = byte(37*index + 19)
	}
	message := encodeIOS16ContextSource(source)
	for index, value := range message {
		if want := source[index] ^ 0x79; value != want {
			t.Fatalf("encoded context byte %d = %x, want %x", index, value, want)
		}
	}
	model := ios16ContextDigestModel()
	if got, want := deriveIOS16ContextDigestFromSource(source), model.deriveMessage(message); got != want {
		t.Fatalf("source digest = %x, direct message digest = %x", got, want)
	}
}

func TestIOS16ContextSeedSyntheticControl(t *testing.T) {
	input := ios16ContextSeedInputs{
		firstPass: [16]uint32{
			0x10203040, 0x21334557, 0x32465a6e, 0x43596f85,
			0x546c849c, 0x657f99b3, 0x7692aeca, 0x87a5c3e1,
			0x98b8d8f8, 0xa9cbee0f, 0xbadf0326, 0xcbf2183d,
			0xdd052d54, 0xee18426b, 0xff2b5782, 0x103e6c99,
		},
		secondPass: [16]uint32{
			0xf0e0d0c0, 0xe3d5c7b9, 0xd6cabeb2, 0xc9bfb5ab,
			0xbcb4aca4, 0xafa9a39d, 0xa29e9a96, 0x9593918f,
			0x88888888, 0x7b7d7f81, 0x6e72767a, 0x61676d73,
			0x545c646c, 0x47515b65, 0x3a46525e, 0x2d3b4957,
		},
	}
	wantIntermediate, err := hex.DecodeString("b69f846d523b2009fee7ccb59a836851")
	if err != nil {
		t.Fatal(err)
	}
	var initial state16Block
	for index := range initial {
		initial[index] = 0xf6
	}
	intermediate := mixIOS16ContextSeedPass(initial, input.firstPass)
	if string(intermediate[:]) != string(wantIntermediate) {
		t.Fatalf("intermediate context seed = %x, want %x", intermediate, wantIntermediate)
	}
	want, err := hex.DecodeString("f6e6d6c6b6a696867666564636261606")
	if err != nil {
		t.Fatal(err)
	}
	got := deriveIOS16ContextSeed(input)
	if string(got[:]) != string(want) {
		t.Fatalf("context seed = %x, want %x", got, want)
	}
}

func TestIOS16ContextStreamHeadSyntheticControl(t *testing.T) {
	source := make([]byte, 67)
	for index := range source {
		source[index] = byte(29*index + 11)
	}
	expanded, err := expandIOS16ContextStreamHead(source)
	if err != nil {
		t.Fatal(err)
	}
	for index, value := range expanded {
		if value != source[index%len(source)] {
			t.Fatalf("expanded context stream byte %d = %x, want %x", index, value, source[index%len(source)])
		}
	}
	got, err := deriveIOS16ContextStreamHead(source)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString("33a60906078a3fa5315056a6b4aa78680953f4111c156044505b8587db69a7f8")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(got[:])
	if string(digest[:]) != string(want) {
		t.Fatalf("context stream head SHA-256 = %x, want %x", digest, want)
	}
}

func TestAssembleIOS16ContextStreamSyntheticControl(t *testing.T) {
	source := make([]byte, 67)
	for index := range source {
		source[index] = byte(29*index + 11)
	}
	stream, err := assembleIOS16ContextStream(source)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString("d9fb0b4bbb5421bbaf6c9aba53aeb560d73fa71248efce61c7591c8f043834e0")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(stream[:])
	if string(digest[:]) != string(want) {
		t.Fatalf("assembled context stream SHA-256 = %x, want %x", digest, want)
	}
}

func TestIOS16ContextSparseSyntheticControl(t *testing.T) {
	source := make([]byte, 67)
	for index := range source {
		source[index] = byte(29*index + 11)
	}
	stream, err := assembleIOS16ContextStream(source)
	if err != nil {
		t.Fatal(err)
	}
	result := applyIOS16ContextSparse(stream)
	wantStream, err := hex.DecodeString("6b610454c87ff7e1c664a5b5fa2781c72049480aa26896eedd6d8e0b3a4f7cf7")
	if err != nil {
		t.Fatal(err)
	}
	streamDigest := sha256.Sum256(result.stream[:])
	if string(streamDigest[:]) != string(wantStream) {
		t.Fatalf("sparse context stream SHA-256 = %x, want %x", streamDigest, wantStream)
	}
	wantSeed, err := hex.DecodeString("93e7683235ffe48cb7e503e33472736f")
	if err != nil {
		t.Fatal(err)
	}
	seed := deriveIOS16ContextSeed(result.state.seedInputs())
	if string(seed[:]) != string(wantSeed) {
		t.Fatalf("sparse context seed = %x, want %x", seed, wantSeed)
	}
	wantPrefix, err := hex.DecodeString("998198c5a024fa42ba29c28e3bc476db")
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := deriveIOS16ContextPrefixFromSource(source)
	if err != nil {
		t.Fatal(err)
	}
	if string(prefix[:]) != string(wantPrefix) {
		t.Fatalf("context prefix = %x, want %x", prefix, wantPrefix)
	}
}

func TestBuildIOS16ContextSourceSyntheticControl(t *testing.T) {
	cyclic := make([]byte, 67)
	for index := range cyclic {
		cyclic[index] = byte(29*index + 11)
	}
	source, err := buildIOS16ContextSource(cyclic)
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := deriveIOS16ContextPrefixFromSource(cyclic)
	if err != nil {
		t.Fatal(err)
	}
	if string(source[:16]) != string(prefix[:]) {
		t.Fatalf("context source prefix = %x, want %x", source[:16], prefix)
	}
	if string(source[16:len(cyclic)]) != string(cyclic[16:]) {
		t.Fatalf("context source cyclic overlay = %x, want %x", source[16:len(cyclic)], cyclic[16:])
	}
	if string(source[len(cyclic):]) != string(ios16ContextSourceTemplate[len(cyclic):]) {
		t.Fatal("context source changed the template beyond the cyclic overlay")
	}
	got, err := deriveIOS16ContextDigestFromCyclicSource(cyclic)
	if err != nil {
		t.Fatal(err)
	}
	want := deriveIOS16ContextDigestFromSource(source)
	if got != want {
		t.Fatalf("cyclic source digest = %x, direct source digest = %x", got, want)
	}
}

func TestBuildIOS16ContextSourceRejectsUnsupportedLengths(t *testing.T) {
	for _, size := range []int{0, 15, ios16ContextMessageBytes + 1} {
		if _, err := buildIOS16ContextSource(make([]byte, size)); err == nil {
			t.Fatalf("cyclic context source length %d was accepted", size)
		}
	}
}

func TestBuildIOS16CyclicSourceSyntheticControl(t *testing.T) {
	variable := make([]byte, 41)
	for index := range variable {
		variable[index] = byte(17*index + 9)
	}
	want, err := hex.DecodeString("a862cca76bffd4b73cc05e8a0bac49adb773acb859f4fcd40c7ef5969836a1da2b1240a59ba0949bcf6ba47518a40d88fc5cb60588d2eb144f4f6dedfa41caa73ae894e1b1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := buildIOS16CyclicSource(variable)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("cyclic context source = %x, want %x", got, want)
	}
	if _, err := deriveIOS16ContextDigestFromVariableSource(variable); err != nil {
		t.Fatal(err)
	}
}

func TestBuildIOS16CyclicSourceRejectsOversizedVariableSource(t *testing.T) {
	if _, err := buildIOS16CyclicSource(make([]byte, ios16ContextMessageBytes-28+1)); err == nil {
		t.Fatal("oversized variable context source was accepted")
	}
}

func TestIOS16ContextStreamHeadRejectsEmptySource(t *testing.T) {
	if _, err := deriveIOS16ContextStreamHead(nil); err == nil {
		t.Fatal("empty context stream source was accepted")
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
