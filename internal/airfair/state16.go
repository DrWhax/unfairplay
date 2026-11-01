package airfair

import (
	"crypto/aes"
	"fmt"
)

const state16ByteValues = 256

type state16Block [aes.BlockSize]byte
type state16Key [aes.BlockSize]byte
type state16ByteEncoding [state16ByteValues]byte
type state16Encoding [aes.BlockSize]state16ByteEncoding

// state16InputModel converts the retained-context state into the external
// input representation consumed by state16Model. The arithmetic is modulo
// 256 and is identical in every lane; only the final XOR is lane-specific.
type state16InputModel struct {
	xorMask state16Block
}

func (model *state16InputModel) apply(state state16Block) state16Block {
	var external state16Block
	for index, value := range state {
		maskedDouble := byte((uint16(value) << 1) & 0xf3)
		encoded := byte(uint16(value) + 0x100 - uint16(maskedDouble) + 0x79)
		external[index] = encoded ^ model.xorMask[index]
	}
	return external
}

// state16Model is the semantic form of the protected retained-state transform:
//
//	source = outputEncoding(AES-128(key, inputEncoding^-1(external)))
//
// Encodings operate independently on each byte. They are data tables, not a
// recovered control-flow graph, and must each be complete permutations.
type state16Model struct {
	key            state16Key
	inputEncoding  state16Encoding
	outputEncoding state16Encoding
}

func invertState16Encoding(encoding state16Encoding) (state16Encoding, error) {
	var inverse state16Encoding
	for position, table := range encoding {
		var seen [state16ByteValues]bool
		for decoded, encoded := range table {
			if seen[encoded] {
				return state16Encoding{}, fmt.Errorf("AirFair state16 byte %d encoding repeats value %d", position, encoded)
			}
			seen[encoded] = true
			inverse[position][encoded] = byte(decoded)
		}
	}
	return inverse, nil
}

func (model *state16Model) apply(external state16Block) (state16Block, error) {
	inputDecoding, err := invertState16Encoding(model.inputEncoding)
	if err != nil {
		return state16Block{}, fmt.Errorf("invert AirFair state16 input encoding: %w", err)
	}
	if _, err := invertState16Encoding(model.outputEncoding); err != nil {
		return state16Block{}, fmt.Errorf("validate AirFair state16 output encoding: %w", err)
	}

	var plaintext state16Block
	for position, value := range external {
		plaintext[position] = inputDecoding[position][value]
	}
	block, err := aes.NewCipher(model.key[:])
	if err != nil {
		return state16Block{}, fmt.Errorf("create AirFair state16 cipher: %w", err)
	}
	var encrypted state16Block
	block.Encrypt(encrypted[:], plaintext[:])
	var source state16Block
	for position, value := range encrypted {
		source[position] = model.outputEncoding[position][value]
	}
	return source, nil
}

// trailerMessageModel maps the state16 source into the exact 48-byte MD5
// message used by both the core key derivation and nested request trailer.
type trailerMessageModel struct {
	sourceInput state16InputModel
	source      state16Model
	head        state16Block
	stateMask   state16Block
	tail        state16Block
}

// ios16TrailerMessageModel is pinned to fairplayd.H2 from iOS 16.7.16 build
// 20H392. DarkPhoenix recovery initially produced byte tables; exhaustive
// evaluation reduced every input table to XOR 0x79 and every output table to
// a lane-specific XOR, leaving an ordinary AES-128 transform.
func ios16TrailerMessageModel() trailerMessageModel {
	model := trailerMessageModel{
		sourceInput: state16InputModel{xorMask: state16Block{
			0xf6, 0xa2, 0x89, 0xdc, 0xd4, 0x2a, 0x80, 0xe9,
			0xef, 0x77, 0x7f, 0x5e, 0xb0, 0xec, 0x72, 0x9f,
		}},
		source: state16Model{
			key: state16Key{
				0x48, 0xd5, 0x41, 0xcc, 0x77, 0x4f, 0x01, 0xdf,
				0x4d, 0x86, 0x77, 0xcd, 0x4f, 0xb0, 0x3a, 0xc4,
			},
		},
		head: state16Block{
			0xd7, 0x6d, 0x47, 0x7d, 0x8e, 0x06, 0x8d, 0x77,
			0x78, 0xb4, 0xc5, 0x0b, 0xe5, 0xb7, 0xb4, 0x1e,
		},
		stateMask: state16Block{
			0x0b, 0x80, 0xb6, 0xbb, 0x34, 0x98, 0xa0, 0x94,
			0xce, 0xe9, 0xbe, 0xb3, 0xe3, 0x7f, 0xba, 0xae,
		},
		tail: state16Block{
			0xfd, 0xd4, 0x56, 0x28, 0x3e, 0xdb, 0x79, 0x7e,
			0xc9, 0x31, 0xa1, 0xed, 0xd3, 0x79, 0x17, 0x2c,
		},
	}
	inputMask := byte(0x79)
	outputMasks := state16Block{
		0x0b, 0x80, 0xb6, 0xbb, 0x34, 0x98, 0xa0, 0x94,
		0xce, 0xe9, 0xbe, 0xb3, 0xe3, 0x7f, 0xba, 0xae,
	}
	for position := range model.source.inputEncoding {
		for value := 0; value < state16ByteValues; value++ {
			model.source.inputEncoding[position][value] = byte(value) ^ inputMask
			model.source.outputEncoding[position][value] = byte(value) ^ outputMasks[position]
		}
	}
	return model
}

func (model *trailerMessageModel) derive(contextState state16Block) (trailerMD5Message, error) {
	external := model.sourceInput.apply(contextState)
	source, err := model.source.apply(external)
	if err != nil {
		return trailerMD5Message{}, err
	}
	var message trailerMD5Message
	copy(message[:aes.BlockSize], model.head[:])
	for index, value := range source {
		message[aes.BlockSize+index] = value ^ model.stateMask[index]
	}
	copy(message[2*aes.BlockSize:], model.tail[:])
	return message, nil
}

func deriveIOS16TrailerMessageFromCyclicSource(cyclicSource []byte) (trailerMD5Message, error) {
	contextState, err := deriveIOS16ContextDigestFromCyclicSource(cyclicSource)
	if err != nil {
		return trailerMD5Message{}, err
	}
	model := ios16TrailerMessageModel()
	return model.derive(contextState)
}

func deriveIOS16TrailerMessageFromVariableSource(variable []byte) (trailerMD5Message, error) {
	cyclicSource, err := buildIOS16CyclicSource(variable)
	if err != nil {
		return trailerMD5Message{}, err
	}
	return deriveIOS16TrailerMessageFromCyclicSource(cyclicSource)
}
