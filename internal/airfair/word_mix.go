package airfair

import (
	"encoding/binary"
	"math/bits"
)

type ios16PayloadStateRemainder struct {
	stateHead [4]byte
}

func packIOS16PayloadEntropyWord(word [4]byte, suffix uint32) [4]byte {
	width := bits.Len32(suffix)
	payloadBits := 27 - width
	payloadMask := uint32(1<<payloadBits) - 1
	source := binary.LittleEndian.Uint32(word[:])
	packed := uint32(width)<<27 |
		(source&payloadMask)<<width |
		suffix
	var result [4]byte
	binary.BigEndian.PutUint32(result[:], packed)
	return result
}

func deriveIOS16PayloadRemainder(
	entropy ios16WordEntropy,
	state ios16PayloadStateRemainder,
) ios16PayloadRemainder {
	var result ios16PayloadRemainder
	result.stateHead = state.stateHead

	packed := packIOS16PayloadEntropyWord(entropy.words[0], 9)
	result.lead = packed[0]
	copy(result.nonce0[:], packed[1:])

	variableBytes := int(entropy.pool[1]) % 25
	result.nonce1 = packIOS16PayloadEntropyWord(entropy.words[1], uint32(variableBytes))
	result.nonce2 = packIOS16PayloadEntropyWord(entropy.words[2], 52)

	suffixes := [...]uint32{1, 1, 4, 1, 1, 2, 4}
	for index, suffix := range suffixes {
		result.tailWords[index] = packIOS16PayloadEntropyWord(entropy.words[index+3], suffix)
	}
	return result
}

// mixIOS16PayloadWord is the exact lane-wise protected transform applied to
// each four-byte word after the second entropy generator. Input bytes retain
// native write order; the transform consumes them in reverse memory order.
func mixIOS16PayloadWord(word [4]byte) uint32 {
	b0, b1, b2, b3 := uint32(word[3]), uint32(word[2]), uint32(word[1]), uint32(word[0])

	left := b0 - (b0 << 1 & 0xdddddddd)
	left = 0x8a000000 + left<<24
	left += 0xe4000000
	left ^= 0x6e000000
	carry := uint32(0x98000000) & (left << 1)
	left += 0x4c8154e1
	left -= carry

	right := b1 - (b1 << 1 & 0x000001f0)
	right = 0xd5f80000 + right<<16
	right ^= 0xd5f80000
	carry = uint32(0x880c0000) & (right << 1)
	right += 0x4406bfe5
	right -= carry
	left ^= 0x4c8154e1
	right ^= 0x4406bfe5
	left |= right
	carry = uint32(0xda3a3ece) & (left << 1)
	left += 0x6d1d1f67
	left -= carry

	right = 0x00311565 + b2
	right -= 0x0000019a & (b2 << 1)
	right = 0xd0426800 + right<<8
	right ^= 0x0157cd00
	carry = uint32(0x38e0da00) & (right << 1)
	right += 0x1c706dd2
	right -= carry
	left ^= 0x6d1d1f67
	right ^= 0x1c706dd2
	left |= right
	carry = uint32(0x36500392) & (left << 1)
	left += 0x1b2801c9
	left -= carry

	right = b3 + 0x27e04dbb
	right -= b3 << 1 & 0x77777777
	left ^= 0x1b2801c9
	right ^= 0x27e04dbb
	right |= left
	left = right ^ 0x4f5fcf5f
	right = uint32(0x9ebf9ebe) & (right << 1)
	return left + right + 0xffb53800
}
