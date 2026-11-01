package airfair

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

const contextBlockBytes = 64

const (
	ios16ContextBlockCount        = 5
	ios16ContextMessageBytes      = 255
	ios16ContextStreamHeadBytes   = 319
	ios16ContextStreamHeadRounds  = 4
	ios16ContextPrefixStreamBytes = 447
)

type contextBlock [contextBlockBytes]byte
type ios16ContextBlocks [ios16ContextBlockCount]contextBlock
type ios16ContextSource [ios16ContextMessageBytes]byte
type ios16ContextMessage [ios16ContextMessageBytes]byte
type ios16ContextStreamHead [ios16ContextStreamHeadBytes]byte
type ios16ContextPrefixStream [ios16ContextPrefixStreamBytes]byte

// ios16ContextSeedInputs contains the two normalized 32-bit terms consumed by
// the retained-context seed mixer. The protected producer computes these terms
// from live context registers and state slots; keeping that still-unrecovered
// source selection outside this type prevents captured device state from being
// mistaken for build constants.
type ios16ContextSeedInputs struct {
	firstPass  [16]uint32
	secondPass [16]uint32
}

// The sparse retained-context transform uses three 64-byte tables. lookup9
// and tailState are literal bytes in fairplayd.H2; tailConstants is assembled
// by eight immediate stores. All three were identical in three independent
// controls and were matched to static provenance rather than captured state.
var ios16ContextLookup9 = [64]byte{
	0xf2, 0x4a, 0xa0, 0xe4, 0xb8, 0x73, 0xc7, 0x53,
	0x58, 0x69, 0xab, 0xf9, 0xdb, 0x3c, 0x2d, 0x27,
	0xeb, 0x0b, 0xa6, 0xa3, 0xd2, 0xf5, 0xa5, 0xba,
	0xf5, 0x11, 0xb9, 0x2f, 0xee, 0x58, 0x0a, 0xa3,
	0x39, 0x56, 0x76, 0xcd, 0x2b, 0x93, 0xd4, 0x47,
	0x98, 0x87, 0xc7, 0xbe, 0x38, 0x7e, 0xb8, 0x58,
	0x31, 0x2a, 0x29, 0x6b, 0x42, 0x04, 0xb4, 0xbd,
	0xd5, 0xbd, 0x68, 0x95, 0xe3, 0x02, 0x18, 0x30,
}

var ios16ContextStreamTailConstants = [64]byte{
	0x63, 0xbf, 0xef, 0xd7, 0x3a, 0x1a, 0x55, 0x5c,
	0xe1, 0x40, 0x78, 0xfb, 0xc6, 0xf3, 0xb1, 0x8e,
	0x0a, 0x57, 0x67, 0xb7, 0x88, 0xd1, 0x6e, 0x7d,
	0xbc, 0x91, 0x64, 0x0e, 0x05, 0x5f, 0x9d, 0x02,
	0xc4, 0xe5, 0x39, 0x32, 0x79, 0xb7, 0x06, 0x27,
	0xab, 0x63, 0x44, 0xb3, 0xaf, 0x9b, 0xd2, 0x65,
	0x60, 0x93, 0x04, 0xa0, 0x4c, 0x19, 0x2b, 0xa0,
	0xb4, 0xc8, 0x36, 0xa0, 0x06, 0x6e, 0xd6, 0x72,
}

var ios16ContextStreamTailState = [64]byte{
	0x40, 0x0e, 0xb3, 0x6b, 0xda, 0x2c, 0x14, 0x6b,
	0xa6, 0xe8, 0xc6, 0x93, 0x60, 0xf7, 0x4c, 0x64,
	0x8c, 0xcc, 0xf8, 0xb1, 0xb5, 0x19, 0x37, 0x10,
	0xee, 0x88, 0x6e, 0x32, 0x32, 0x77, 0x42, 0x9e,
	0xf6, 0xe8, 0xf2, 0xc6, 0x37, 0x9f, 0x55, 0xa7,
	0x24, 0x9c, 0x85, 0xae, 0x41, 0xa5, 0x48, 0x2e,
	0x1c, 0x3d, 0x24, 0xdd, 0x84, 0x6d, 0xca, 0x55,
	0x59, 0xfb, 0x26, 0x35, 0x1f, 0x2a, 0xc3, 0x6f,
}

// ios16ContextSourceTemplate is copied from build data at RVAs 0xd6d230 and
// 0xd6c438 plus the immediate tail emitted at RVA 0xb84f24. The producer
// overlays its cyclic source and recovered 16-byte prefix on this template.
var ios16ContextSourceTemplate = ios16ContextSource{
	0x76, 0x25, 0xea, 0x57, 0xc6, 0x50, 0x69, 0x68,
	0x5a, 0xc0, 0xd7, 0xcd, 0xfd, 0x4d, 0xc6, 0x58,
	0x8a, 0x18, 0xfc, 0x2a, 0xcf, 0x71, 0x74, 0x4b,
	0xe6, 0x87, 0x31, 0xbd, 0x09, 0x94, 0x12, 0x1e,
	0xfe, 0xf4, 0xb7, 0xad, 0x82, 0x8a, 0xaf, 0xd7,
	0x92, 0x05, 0xdb, 0xe5, 0xb9, 0x16, 0xce, 0x5c,
	0x19, 0xaa, 0xb1, 0x1d, 0xa1, 0xe8, 0xa0, 0x48,
	0x22, 0x31, 0xe2, 0x4d, 0x4b, 0x41, 0xca, 0xa7,
	0x3a, 0xe8, 0x94, 0xe1, 0xb1, 0x6f, 0xe1, 0xbb,
	0x97, 0x93, 0xf2, 0xb3, 0x8f, 0xcd, 0xce, 0xc7,
	0xa2, 0x2f, 0x12, 0x63, 0x3d, 0xf8, 0xda, 0x17,
	0xeb, 0xf8, 0xf4, 0x1e, 0x6f, 0x7f, 0xf5, 0xcc,
	0xfa, 0x00, 0x8e, 0xf9, 0xfb, 0x21, 0x7e, 0x8e,
	0x04, 0xca, 0x97, 0x2a, 0xa7, 0x18, 0x98, 0x4d,
	0x8b, 0xa2, 0x88, 0x7b, 0xff, 0x72, 0x8d, 0x7a,
	0x2d, 0x5d, 0x10, 0xaf, 0x01, 0xc1, 0x5b, 0xd2,
	0xbc, 0x57, 0x73, 0x4c, 0xaa, 0xb1, 0x2e, 0x84,
	0xae, 0xa7, 0x81, 0xb4, 0xc2, 0x5e, 0x53, 0x33,
	0x51, 0x3f, 0xb0, 0x86, 0x41, 0xb8, 0xda, 0x29,
	0x76, 0x25, 0xdf, 0x7f, 0x30, 0x4e, 0x06, 0xea,
	0x7c, 0x16, 0x5e, 0x6b, 0xd5, 0x56, 0x65, 0xbe,
	0x9b, 0xc9, 0x64, 0x82, 0x08, 0xb9, 0xa9, 0x4c,
	0x48, 0x04, 0xe5, 0x2c, 0x19, 0x30, 0x66, 0x54,
	0x61, 0x61, 0xc5, 0xec, 0xba, 0x74, 0xa3, 0x97,
	0x33, 0x4c, 0xee, 0x8e, 0xd5, 0xa8, 0x4e, 0x71,
	0x4b, 0x46, 0xc7, 0xa1, 0x70, 0xf3, 0x92, 0x94,
	0xef, 0xcf, 0x1f, 0x5e, 0x7e, 0x5e, 0x9a, 0xa3,
	0x55, 0xe2, 0xb5, 0x83, 0x15, 0xaa, 0x24, 0xfe,
	0xea, 0x14, 0xf1, 0x17, 0xe1, 0x67, 0x1e, 0x5d,
	0xc3, 0xa7, 0xde, 0x04, 0xdd, 0xb9, 0xa7, 0x25,
	0x4d, 0x3a, 0x85, 0xc3, 0xa0, 0x3d, 0x82, 0xd0,
	0x60, 0x51, 0xfc, 0xe2, 0xbf, 0xb8, 0xb1,
}

// ios16CyclicSourceHead is the fixed 20-byte replacement written at RVA
// 0xb84ff8 before the variable overlay and header mixer.
var ios16CyclicSourceHead = [20]byte{
	0xdf, 0x15, 0xb7, 0xdc, 0x14, 0x80, 0x57, 0x34,
	0xbb, 0x47, 0xd5, 0x01, 0x84, 0x23, 0xda, 0x3e,
	0x20, 0xe4, 0x37, 0x23,
}

type contextDigestModel struct {
	compressor contextCompressor
	initial    state16Block
}

// contextCompressor is the recovered retained-context compression stage. Its
// first two phases use MD5's F/G recurrences. After round 31 it performs one
// state-dependent eight-index cycle over the message words, then completes the
// H/I recurrences. Feed-forward uses the native byte representation.
type contextCompressor struct {
	roundConstants   [64]uint32
	permutationMasks [4]uint32
	feedforwardMasks [4]uint32
}

var contextRotations = [64]int{
	7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
	5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
	4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
	6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
}

// ios16ContextCompressor is pinned to fairplayd.H2 from iOS 16.7.16 build
// 20H392 (SHA-256 e3eab59230aea545ed6a46ec058fa73ac30345c3d1e7adda379116bf818b07bb).
// These are build constants, not captured account or device state.
func ios16ContextCompressor() contextCompressor {
	return contextCompressor{
		roundConstants: [64]uint32{
			0xf305779e, 0xbb336fe1, 0xa8b610e6, 0x646f4766,
			0x39043176, 0xaa8847d2, 0x489ee647, 0x55338472,
			0xeb7a8f90, 0xa863458f, 0x2f089489, 0x7b306e5f,
			0x52ab5402, 0x9e08e1c5, 0xe83bef02, 0x8b770afc,
			0x4e1f64dd, 0x52361e86, 0xabec7f5b, 0xc3016a3f,
			0x1363ad74, 0x85265fd5, 0xfe5ec8cf, 0x0935cbda,
			0x507414a6, 0x3c48d3fb, 0xc143e1be, 0x4f153466,
			0x1da36bfb, 0x250cfb1a, 0xf7de5590, 0xf61ab18b,
			0xf08d0440, 0x572cc981, 0xa3de5126, 0x219d575e,
			0x8b547f10, 0x8d107832, 0x0ee0558a, 0x52f047e3,
			0x7dce431f, 0x4cf2ca0b, 0xeb076373, 0x3b70f50b,
			0x2ada2b0c, 0xb587eac8, 0xab06f9b8, 0x6a438a68,
			0xf03fe59d, 0x81ed2a96, 0xcca652b4, 0xb909f0af,
			0xeedafe4a, 0xa52d8247, 0x2913dc4c, 0xae95802b,
			0x635675db, 0x167d9753, 0xdefe2205, 0x4c2a626e,
			0xa04d7a3c, 0x4686c4bc, 0xc6d712bc, 0x6dee6893,
		},
		permutationMasks: [4]uint32{0x109cba67, 0x2e849988, 0x4d95af59, 0x68ac1b21},
		feedforwardMasks: [4]uint32{0x4ae5f8b0, 0x7e67a610, 0x64216a7e, 0x65961d72},
	}
}

func ios16ContextDigestModel() contextDigestModel {
	return contextDigestModel{
		compressor: ios16ContextCompressor(),
		initial: state16Block{
			0xa8, 0x99, 0x8c, 0xf4, 0x99, 0xce, 0x99, 0xa8,
			0xce, 0xac, 0x6c, 0xf6, 0xce, 0x6c, 0xa8, 0x85,
		},
	}
}

func (model *contextDigestModel) derive(blocks ios16ContextBlocks) state16Block {
	state := model.initial
	for _, block := range blocks {
		state = model.compressor.compress(state, block)
	}
	return state
}

func ios16ContextBlocksFromMessage(message ios16ContextMessage) ios16ContextBlocks {
	var blocks ios16ContextBlocks
	for index, value := range message {
		blocks[index/contextBlockBytes][index%contextBlockBytes] = value
	}
	blocks[3][63] = 0x39
	binary.LittleEndian.PutUint64(blocks[4][56:], uint64(ios16ContextMessageBytes*8))
	return blocks
}

func (model *contextDigestModel) deriveMessage(message ios16ContextMessage) state16Block {
	return model.derive(ios16ContextBlocksFromMessage(message))
}

// encodeIOS16ContextSource is the final source-to-compressor encoding. Native
// execution applies the same 0x79 whitening byte to all 255 source bytes before
// splitting them into the five recovered compressor blocks.
func encodeIOS16ContextSource(source ios16ContextSource) ios16ContextMessage {
	var message ios16ContextMessage
	for index, value := range source {
		message[index] = value ^ 0x79
	}
	return message
}

func deriveIOS16ContextDigestFromSource(source ios16ContextSource) state16Block {
	model := ios16ContextDigestModel()
	return model.deriveMessage(encodeIOS16ContextSource(source))
}

// mixIOS16ContextSeedByte is the exact low-byte result of the native 32-bit
// arithmetic. The apparently wider mask matters to the instruction semantics,
// even though only the resulting low byte is retained.
func mixIOS16ContextSeedByte(value uint32) byte {
	return byte(value - ((value << 1) & 0xfffffff3) + 0x79)
}

func mixIOS16ContextSeedPass(state state16Block, terms [16]uint32) state16Block {
	for index, term := range terms {
		state[index] = mixIOS16ContextSeedByte(term + uint32(state[index]^0x79))
	}
	return state
}

// deriveIOS16ContextSeed replaces the flattened native implementation with
// its recovered semantics: initialize all lanes to 0xf6, then apply two
// independent 16-lane passes. This stage was verified at every intermediate
// store across three successful iOS 16.7.16 controls.
func deriveIOS16ContextSeed(input ios16ContextSeedInputs) state16Block {
	var state state16Block
	for index := range state {
		state[index] = 0xf6
	}
	state = mixIOS16ContextSeedPass(state, input.firstPass)
	return mixIOS16ContextSeedPass(state, input.secondPass)
}

func expandIOS16ContextStreamHead(source []byte) (ios16ContextStreamHead, error) {
	var state ios16ContextStreamHead
	if len(source) == 0 {
		return state, fmt.Errorf("AirFair context stream source is empty")
	}
	for index := range state {
		state[index] = source[index%len(source)]
	}
	return state, nil
}

// mixIOS16ContextStreamHead is the recovered in-place four-round transform for
// the first 319 bytes of the retained-context stream. Its three source indices
// are unsigned 32-bit counters. Their initial negative-looking values wrap at
// 2^32 before reduction modulo 319; replacing that behavior with signed modulo
// changes 318 or 319 output bytes in observed controls.
func mixIOS16ContextStreamHead(state ios16ContextStreamHead) ios16ContextStreamHead {
	const steps = ios16ContextStreamHeadBytes * ios16ContextStreamHeadRounds
	for step := uint32(0); step < steps; step++ {
		lane := step % ios16ContextStreamHeadBytes
		a := state[(uint32(0xfffffff3)+step)%ios16ContextStreamHeadBytes]
		b := state[(uint32(0xffffffc7)+step)%ios16ContextStreamHeadBytes]
		c := state[(uint32(0xffffff65)+step)%ios16ContextStreamHeadBytes]
		mixed := state[lane] ^ (bits.RotateLeft8(a, 3) ^ 0xcb) ^ 0x79
		mixed += bits.RotateLeft8(b, 5) ^ 0x2f
		value := uint32(mixed^0xbf) - uint32(bits.RotateLeft8(c, 7)^0xbc) +
			uint32((mixed&0x3f)<<1) + 0x41
		state[lane] = mixIOS16ContextSeedByte(value)
	}
	return state
}

func deriveIOS16ContextStreamHead(source []byte) (ios16ContextStreamHead, error) {
	state, err := expandIOS16ContextStreamHead(source)
	if err != nil {
		return state, err
	}
	return mixIOS16ContextStreamHead(state), nil
}

// assembleIOS16ContextStream builds the state immediately before the protected
// sparse update stage: a mixed 319-byte cyclic head followed by its two static
// 64-byte tables.
func assembleIOS16ContextStream(source []byte) (ios16ContextPrefixStream, error) {
	var stream ios16ContextPrefixStream
	head, err := deriveIOS16ContextStreamHead(source)
	if err != nil {
		return stream, err
	}
	copy(stream[:319], head[:])
	copy(stream[319:383], ios16ContextStreamTailConstants[:])
	copy(stream[383:], ios16ContextStreamTailState[:])
	return stream, nil
}

func deriveIOS16ContextPrefixFromSource(source []byte) (state16Block, error) {
	stream, err := assembleIOS16ContextStream(source)
	if err != nil {
		return state16Block{}, err
	}
	sparse := applyIOS16ContextSparse(stream)
	seed := deriveIOS16ContextSeed(sparse.state.seedInputs())
	return deriveIOS16ContextPrefix(seed, sparse.stream), nil
}

func buildIOS16ContextSource(cyclicSource []byte) (ios16ContextSource, error) {
	if len(cyclicSource) < 16 || len(cyclicSource) > ios16ContextMessageBytes {
		return ios16ContextSource{}, fmt.Errorf("AirFair cyclic context source length %d is outside [16,%d]", len(cyclicSource), ios16ContextMessageBytes)
	}
	source := ios16ContextSourceTemplate
	copy(source[:], cyclicSource)
	prefix, err := deriveIOS16ContextPrefixFromSource(cyclicSource)
	if err != nil {
		return ios16ContextSource{}, err
	}
	copy(source[:16], prefix[:])
	return source, nil
}

// buildIOS16CyclicSource overlays the variable retained-context material on
// the build template and applies the recovered 28-byte header mixer. Native
// execution places the variable bytes at offset 20 and reports a cyclic source
// length of 28 plus the variable length.
func buildIOS16CyclicSource(variable []byte) ([]byte, error) {
	const headerBytes = 28
	if len(variable) > ios16ContextMessageBytes-headerBytes {
		return nil, fmt.Errorf("AirFair variable context source has %d bytes, want at most %d", len(variable), ios16ContextMessageBytes-headerBytes)
	}
	state := ios16ContextSourceTemplate
	copy(state[:20], ios16CyclicSourceHead[:])
	for index, value := range variable {
		state[20+index] ^= value
	}
	word := uint32(0x0af02fea)
	for step := 0; step < headerBytes; step++ {
		mixed := word << 1
		mixed = (mixed + 0x58) & 0x4c
		mixed = (word - mixed + 0x12) ^ 0xe7
		tail := uint32(0xb0eaf876) + word
		destination := word + 0xf50fd016
		mixed += tail
		maskedDouble := (mixed << 1) & 0x68
		mixed = (mixed - maskedDouble + 0x34) ^ uint32(state[destination]) ^ 0x34
		state[destination] = byte(mixed)
		word++
	}
	result := make([]byte, headerBytes+len(variable))
	copy(result, state[:len(result)])
	return result, nil
}

func deriveIOS16ContextDigestFromCyclicSource(cyclicSource []byte) (state16Block, error) {
	source, err := buildIOS16ContextSource(cyclicSource)
	if err != nil {
		return state16Block{}, err
	}
	return deriveIOS16ContextDigestFromSource(source), nil
}

func deriveIOS16ContextDigestFromVariableSource(variable []byte) (state16Block, error) {
	cyclicSource, err := buildIOS16CyclicSource(variable)
	if err != nil {
		return state16Block{}, err
	}
	return deriveIOS16ContextDigestFromCyclicSource(cyclicSource)
}

// mixIOS16ContextPrefixFinal is the final in-place permutation used to produce
// the first 16 context-message bytes. Earlier producer stages supply its input.
func mixIOS16ContextPrefixFinal(state state16Block) state16Block {
	for step := 0; step < 256; step++ {
		index := step & 15
		state[index] ^= bits.RotateLeft8(state[(index+9)&15]^0x79, 1) ^
			bits.RotateLeft8(state[(index+11)&15]^0x79, 6) ^
			bits.RotateLeft8(state[(index+15)&15]^0x79, 5)
	}
	return state
}

func foldIOS16ContextPrefix(state state16Block, stream []byte) state16Block {
	for index, value := range stream {
		state[index&15] ^= value ^ 0x79
	}
	return state
}

func deriveIOS16ContextPrefix(seed state16Block, stream ios16ContextPrefixStream) state16Block {
	// Native execution folds the two 64-byte tails first, followed by the
	// 319-byte head. XOR makes the segment order immaterial, but each segment
	// deliberately resets its lane index.
	state := foldIOS16ContextPrefix(seed, stream[319:383])
	state = foldIOS16ContextPrefix(state, stream[383:447])
	state = foldIOS16ContextPrefix(state, stream[:319])
	return mixIOS16ContextPrefixFinal(state)
}

func (compressor *contextCompressor) compress(initial state16Block, block contextBlock) state16Block {
	var words [16]uint32
	for index := range words {
		words[index] = binary.LittleEndian.Uint32(block[index*4:])
	}
	a := binary.LittleEndian.Uint32(initial[0:4])
	b := binary.LittleEndian.Uint32(initial[4:8])
	c := binary.LittleEndian.Uint32(initial[8:12])
	d := binary.LittleEndian.Uint32(initial[12:16])
	for round := 0; round < 64; round++ {
		if round == 32 {
			compressor.permuteWords(&words, a, b, c, d)
		}
		var function uint32
		var word int
		switch {
		case round < 16:
			function = (b & c) | (^b & d)
			word = round
		case round < 32:
			function = (d & b) | (^d & c)
			word = (5*round + 1) % 16
		case round < 48:
			function = b ^ c ^ d
			word = (3*round + 5) % 16
		default:
			function = c ^ (b | ^d)
			word = (7 * round) % 16
		}
		mixed := a + function + words[word] + compressor.roundConstants[round]
		a, d, c, b = d, c, b, b+bits.RotateLeft32(mixed, contextRotations[round])
	}
	return compressor.feedforward(initial, [4]uint32{a, b, c, d})
}

func (compressor *contextCompressor) permuteWords(words *[16]uint32, a, b, c, d uint32) {
	encoded := [4]uint32{
		a ^ compressor.permutationMasks[0],
		b ^ compressor.permutationMasks[1],
		c ^ compressor.permutationMasks[2],
		d ^ compressor.permutationMasks[3],
	}
	indices := [8]int{
		int(encoded[0]&0xf) ^ 7,
		int(encoded[1]&0xf) ^ 8,
		int(encoded[2]&0xf) ^ 9,
		int(encoded[3]&0xf) ^ 1,
		int((encoded[0]>>4)&0xf) ^ 6,
		int((encoded[1]>>4)&0xf) ^ 8,
		int((encoded[2]>>4)&0xf) ^ 5,
		int((encoded[3]>>4)&0xf) ^ 2,
	}
	saved := words[indices[0]]
	for index := 0; index < len(indices)-1; index++ {
		words[indices[index]] = words[indices[index+1]]
	}
	words[indices[len(indices)-1]] = saved
}

func (compressor *contextCompressor) feedforward(initial state16Block, working [4]uint32) state16Block {
	output := initial
	a := working[0] ^ compressor.feedforwardMasks[0]
	b := working[1] ^ compressor.feedforwardMasks[1]
	c := working[2] ^ compressor.feedforwardMasks[2]
	d := working[3] ^ compressor.feedforwardMasks[3]
	output[0] = byte(uint32(output[0]) + (a ^ 0x4b) + (((a << 1) & 0xfffffff7) ^ 0x60) + 5)
	output[1] = byte(uint32(output[1]) + (0x82 ^ (a >> 8)) + ((0xf4 & (a >> 7)) ^ 0xf0) - 0x7a)
	output[2] = byte(uint32(output[2]) + (0xcb ^ (a >> 16)) + ((0x5c & (a >> 15)) ^ 0x48) - 0x2e)
	output[3] = byte(uint32(output[3]) + (0xb4 ^ (a >> 24)) + (((a >> 23) & 0xfc) ^ 0x94) + 2)
	output[4] = byte(uint32(output[4]) + (b ^ 0xec) + (((b << 1) & 0xf8) ^ 0x20) + 4)
	output[5] = byte(uint32(output[5]) + (0x4b ^ (b >> 8)) + ((0xda & (b >> 7)) ^ 0x48) + 0x13)
	output[6] = byte(uint32(output[6]) + (0x5b ^ (b >> 16)) + (((b >> 15) & 0x78) ^ 0x48) - 0x3c)
	output[7] = byte(uint32(output[7]) + (0xc9 ^ (b >> 24)) + ((0x6e & (b >> 23)) ^ 0x6c) + 0x49)
	output[8] = byte(uint32(output[8]) + (c ^ 0x82) + (0xf8 & ^(c << 1)) + 4)
	output[9] = byte(uint32(output[9]) + (0x91 ^ (c >> 8)) + ((0xf6 & (c >> 7)) ^ 0xd4) + 5)
	output[10] = byte(uint32(output[10]) + ((c >> 16) ^ 0x1f) + (((c >> 15) & 0x7c) ^ 0x40) - 0x3e)
	output[11] = byte(uint32(output[11]) + (0x1a ^ (c >> 24)) + (((c >> 23) & 0xfc) ^ 0xc8) - 0x7e)
	output[12] = byte(uint32(output[12]) + (d ^ 0x84) + ((0xec & (d << 1)) ^ 0xe4) + 0x0a)
	output[13] = byte(uint32(output[13]) + ((d >> 8) ^ 0x62) + (0x3a ^ ((d >> 8) << 1)) - 0x7f)
	output[14] = byte(uint32(output[14]) + (0x4c ^ (d >> 16)) + ((0xb4 & (d >> 15)) ^ 0x24) + 0x26)
	output[15] = byte(uint32(output[15]) + ((d >> 24) ^ 0x99999999) + (((d >> 23) & 0xf8) ^ 0xc8) + 4)
	return output
}
