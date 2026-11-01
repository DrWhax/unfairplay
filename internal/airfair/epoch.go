package airfair

// ios16PayloadEpochCounter is the retained protected counter consumed by one
// mode-7 request. Native execution copies the current word into the payload
// workspace and increments the retained word after use.
type ios16PayloadEpochCounter uint32

type ios16PayloadEpoch [4]byte

// deriveIOS16PayloadEpoch replaces the protected word and byte mixers with
// their exact 32-bit semantics. Arithmetic is intentionally uint32 throughout.
func deriveIOS16PayloadEpoch(counter ios16PayloadEpochCounter) ios16PayloadEpoch {
	word := uint32(counter)
	mixedMask := (0x493c09fc + word<<1) & 0xe7e2363e
	mixed := word - mixedMask + 0x188f201d

	value := uint32(0x73) ^ mixed>>24
	encoded0 := value - (value<<1)&0xfffffff3 + 0x79

	value = mixed >> 16
	left := value ^ 0xfffffff1
	right := left & 0xfffffffb
	right ^= value & 2
	encoded1 := left - right<<1 + 0x79

	value = mixed >> 8
	left = value ^ 0x1b
	right = left | 0xfffffff9
	right ^= value
	right = 0x3b ^ right<<1
	encoded2 := left + right + 0x7a

	encoded3 := mixed ^ 0x66666666
	return ios16PayloadEpoch{
		byte(encoded0) ^ 0x79,
		byte(encoded1) ^ 0x79,
		byte(encoded2) ^ 0x79,
		byte(encoded3) ^ 0x79,
	}
}
