package airfair

import "fmt"

const (
	ios16PrefixPoolBytes     = 113
	ios16PayloadEntropyWords = 10
	ios16WordEntropyLimit    = 4096
)

var (
	ios16PrefixPoolMask = [ios16PrefixPoolBytes]byte{
		0x63, 0xb9, 0x4b, 0x41, 0x09, 0xf7, 0x39, 0x70, 0x9e, 0xed, 0x8e, 0x35,
		0x3c, 0x1e, 0x14, 0x9f, 0xfe, 0x27, 0x8e, 0x06, 0xab, 0x8f, 0xfb, 0xb7,
		0xe7, 0x9e, 0xcf, 0x52, 0xa8, 0xe3, 0x98, 0x8f, 0x9e, 0x1c, 0x8e, 0xe4,
		0xa5, 0xce, 0x8d, 0xf6, 0x9e, 0x53, 0xee, 0x3f, 0x10, 0x23, 0x59, 0x6f,
		0x6f, 0xff, 0x7e, 0xa7, 0xee, 0x8d, 0xc6, 0xa1, 0x58, 0x13, 0x29, 0x5f,
		0x6f, 0xce, 0x3e, 0xd6, 0x80, 0xfd, 0xa8, 0xf1, 0x08, 0x43, 0x38, 0xaf,
		0x21, 0x3e, 0x31, 0xb0, 0xce, 0x37, 0xdf, 0xb9, 0xc4, 0x3e, 0xd5, 0x23,
		0xea, 0xb2, 0xba, 0x2e, 0xa2, 0x23, 0xea, 0x6a, 0xc0, 0x7e, 0x93, 0x46,
		0xd9, 0x47, 0x8a, 0x99, 0xb0, 0x84, 0xe0, 0x9c, 0xfc, 0x87, 0xad, 0x7f,
		0x51, 0x7e, 0x19, 0x66, 0x01,
	}
	ios16PayloadWordMask = [4]byte{0x00, 0xfb, 0xad, 0x91}
	ios16PrefixPoolTail  = [26]byte{
		0xce, 0xcc, 0x00, 0x5e, 0x92, 0x28, 0x54, 0x9a, 0xc6, 0xe4, 0x18, 0x56, 0x8a,
		0xcc, 0x00, 0x5e, 0x92, 0x28, 0x54, 0x9a, 0xc6, 0xe4, 0x18, 0x56, 0x8a, 0x50,
	}
)

type ios16WordEntropy struct {
	pool  [ios16PrefixPoolBytes]byte
	words [ios16PayloadEntropyWords][4]byte
}

type ios16WordSelections struct {
	prefixVariable       []byte
	payloadVariableBytes int
}

func deriveIOS16WordSelections(entropy ios16WordEntropy) ios16WordSelections {
	offset := int(entropy.pool[0]) % 99
	variableBytes := int(entropy.pool[0]) % 42
	if variableBytes < 17 {
		variableBytes += 17
	}
	source := make([]byte, 0, len(entropy.pool)+len(ios16PrefixPoolTail))
	source = append(source, entropy.pool[:]...)
	source = append(source, ios16PrefixPoolTail[:]...)
	return ios16WordSelections{
		prefixVariable:       append([]byte(nil), source[offset:offset+variableBytes]...),
		payloadVariableBytes: int(entropy.pool[1]) % 25,
	}
}

func generateIOS16WordEntropy(state *airfairEntropyState, startIndex int) (ios16WordEntropy, error) {
	var result ios16WordEntropy
	if state == nil {
		return result, fmt.Errorf("AirFair word entropy state is nil")
	}
	index := startIndex
	word := uint32(0)
	lane := 4
	attempts := 0
	nextByte := func() (byte, error) {
		if attempts >= ios16WordEntropyLimit {
			return 0, fmt.Errorf("AirFair word entropy exceeded %d attempts", ios16WordEntropyLimit)
		}
		attempts++
		if lane == 4 {
			var err error
			word, err = state.nextAt(index)
			if err != nil {
				return 0, err
			}
			index = (index + 1) % mt19937Words
			lane = 0
		}
		value := byte(word >> (8 * lane))
		lane++
		return value, nil
	}
	for offset := len(result.pool) - 1; offset >= 0; {
		value, err := nextByte()
		if err != nil {
			return result, err
		}
		value ^= ios16PrefixPoolMask[offset]
		if value == 0 {
			continue
		}
		result.pool[offset] = value
		offset--
	}

	// The word stage starts on a fresh tempered word. The first two words use
	// consecutive slots; the third starts 12 slots after the second.
	lane = 4
	for wordIndex := range result.words {
		if wordIndex == 2 {
			index = (state.index + 12) % mt19937Words
		}
		value, err := state.nextAt(index)
		if err != nil {
			return result, err
		}
		index = (index + 1) % mt19937Words
		for byteIndex := range result.words[wordIndex] {
			encoded := byte(value>>(8*byteIndex)) ^ ios16PayloadWordMask[byteIndex]
			if encoded == 0 {
				return result, fmt.Errorf("AirFair payload entropy word %d contains unsupported zero byte", wordIndex)
			}
			result.words[wordIndex][byteIndex] = encoded
		}
	}
	return result, nil
}
