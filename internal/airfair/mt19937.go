package airfair

const (
	mt19937TemperMaskB = uint32(0x9d2c5680)
	mt19937TemperMaskC = uint32(0xefc60000)
)

// temperMT19937 is the exact four-step word tempering used by both native
// nonzero-byte producers. Their 624-word state update is build-specific and is
// deliberately not modeled as the standard MT19937 twist.
func temperMT19937(value uint32) uint32 {
	value ^= value >> 11
	value ^= value << 7 & mt19937TemperMaskB
	value ^= value << 15 & mt19937TemperMaskC
	value ^= value >> 18
	return value
}
