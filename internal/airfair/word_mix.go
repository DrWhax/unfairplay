package airfair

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
