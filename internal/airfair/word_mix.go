package airfair

import (
	"encoding/binary"
	"math/bits"
)

type ios16PayloadStateRemainder struct {
	lead      byte
	stateHead [4]byte
}

func deriveIOS16PayloadRemainder(
	entropy ios16WordEntropy,
	state ios16PayloadStateRemainder,
) ios16PayloadRemainder {
	var result ios16PayloadRemainder
	result.lead = state.lead
	result.stateHead = state.stateHead

	word := entropy.words[0]
	result.nonce0[0] = word[1]>>4 | (word[2]&0x0f)<<4
	result.nonce0[1] = word[0]>>4 | (word[1]&0x0f)<<4
	result.nonce0[2] = 0x09 ^ (word[0]&0x0f)<<4

	word = entropy.words[1]
	variableBytes := int(entropy.pool[1]) % 25
	variableWidth := bits.Len8(uint8(variableBytes))
	payloadBits := 27 - variableWidth
	payloadMask := uint32(1<<payloadBits) - 1
	payloadWord := uint32(word[0]) | uint32(word[1])<<8 | uint32(word[2])<<16
	packed := uint32(variableWidth)<<27 |
		(payloadWord&payloadMask)<<variableWidth |
		uint32(variableBytes)
	binary.BigEndian.PutUint32(result.nonce1[:], packed)

	word = entropy.words[2]
	result.nonce2[0] = 0x30 ^ (word[2]>>2)&0x07
	result.nonce2[1] = word[1]>>2 | (word[2]&0x03)<<6
	result.nonce2[2] = word[0]>>2 | (word[1]&0x03)<<6
	result.nonce2[3] = 0x34 ^ (word[0]&0x03)<<6

	for _, wordIndex := range [...]int{3, 4, 6, 7} {
		word = entropy.words[wordIndex]
		result.tailWords[wordIndex-3][0] = 0x08 ^ word[2]>>7 ^ (word[3]&0x03)<<1
		result.tailWords[wordIndex-3][1] = word[1]>>7 | (word[2]&0x7f)<<1
		result.tailWords[wordIndex-3][2] = word[0]>>7 | (word[1]&0x7f)<<1
		result.tailWords[wordIndex-3][3] = 0x01 ^ (word[0]&0x7f)<<1
	}

	for _, wordIndex := range [...]int{5, 9} {
		word = entropy.words[wordIndex]
		tailIndex := wordIndex - 3
		result.tailWords[tailIndex][0] = 0x18 ^ (word[2]>>5)&0x07
		result.tailWords[tailIndex][1] = word[1]>>5 | (word[2]&0x1f)<<3
		result.tailWords[tailIndex][2] = word[0]>>5 | (word[1]&0x1f)<<3
		result.tailWords[tailIndex][3] = 0x04 ^ (word[0]&0x1f)<<3
	}

	word = entropy.words[8]
	result.tailWords[5][0] = 0x10 ^ word[2]>>6 ^ (word[3]&0x01)<<2
	result.tailWords[5][1] = word[1]>>6 | (word[2]&0x3f)<<2
	result.tailWords[5][2] = word[0]>>6 | (word[1]&0x3f)<<2
	result.tailWords[5][3] = 0x02 ^ (word[0]&0x3f)<<2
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
