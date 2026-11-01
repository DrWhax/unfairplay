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
