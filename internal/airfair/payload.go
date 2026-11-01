package airfair

import "fmt"

const ios16PayloadFixedBytes = 143

var (
	ios16PayloadDelimiter = [4]byte{0x92, 0xda, 0x10, 0x5c}
	ios16PayloadTailFixed = [...][8]byte{
		{0x1b, 0x94, 0xcb, 0xe1},
		{0x01, 0x89, 0xa2, 0x9f, 0x62},
		{0xec, 0xaf, 0x97, 0x79, 0x31},
		{0x00, 0x00, 0x00, 0x02, 0xe4, 0x03, 0xdd, 0x27},
		{0x01, 0xb3, 0x33, 0x59, 0xa1},
		{0x01, 0x62, 0xb0, 0x4d, 0x12},
		{0x00, 0x00, 0x45, 0xd0, 0xc7, 0x6e},
		{0x00, 0x00, 0x00, 0x06},
	}
	ios16PayloadTailFixedBytes = [...]int{4, 5, 5, 8, 5, 5, 6, 4}
)

// ios16PayloadMaterial names the variable fields of the mode-7 payload. The
// native producer obtains these values from two retained-context nonzero-byte
// streams; serialization itself is independent of that entropy producer.
type ios16PayloadMaterial struct {
	lead          byte
	nonce0        [3]byte
	head          [4]byte
	nonce1        [4]byte
	variableState []byte
	nonce2        [4]byte
	state         [52]byte
	tailWords     [7][4]byte
}

type ios16PayloadRemainder struct {
	lead      byte
	nonce0    [3]byte
	nonce1    [4]byte
	nonce2    [4]byte
	stateHead [4]byte
	tailWords [7][4]byte
}

func deriveIOS16PayloadMaterial(
	entropy ios16RetainedEntropy,
	variableBytes int,
	remainder ios16PayloadRemainder,
) (ios16PayloadMaterial, state16Block, error) {
	const overwriteVariableOffset = 68 - 62
	var material ios16PayloadMaterial
	var tag state16Block
	if variableBytes < 0 || variableBytes > len(entropy.overwrite)-overwriteVariableOffset {
		return material, tag, fmt.Errorf("AirFair payload variable state has invalid length %d", variableBytes)
	}
	material.lead = remainder.lead
	material.nonce0 = remainder.nonce0
	copy(material.head[:], entropy.primary[62:66])
	material.nonce1 = remainder.nonce1
	material.variableState = append([]byte(nil), entropy.overwrite[overwriteVariableOffset:overwriteVariableOffset+variableBytes]...)
	material.nonce2 = remainder.nonce2
	copy(material.state[:4], remainder.stateHead[:])
	stateTailOffset := 144 + int(entropy.primary[144])%96
	copy(material.state[4:], entropy.primary[stateTailOffset:stateTailOffset+48])
	material.tailWords = remainder.tailWords
	tagOffset := int(entropy.primary[0]) % 111
	copy(tag[:], entropy.primary[tagOffset:tagOffset+len(tag)])
	return material, tag, nil
}

func buildIOS16Payload(material ios16PayloadMaterial) ([]byte, error) {
	if len(material.variableState) > maximumTransportEnvelopeBytes-ios16PayloadFixedBytes {
		return nil, fmt.Errorf("AirFair payload variable state has invalid length %d", len(material.variableState))
	}

	payload := make([]byte, 0, ios16PayloadFixedBytes+len(material.variableState))
	payload = append(payload, 1, material.lead)
	payload = append(payload, material.nonce0[:]...)
	payload = append(payload, material.head[:]...)
	payload = append(payload, material.nonce1[:]...)
	payload = append(payload, material.variableState...)
	payload = append(payload, ios16PayloadDelimiter[:]...)
	payload = append(payload, material.nonce2[:]...)
	payload = append(payload, material.state[:]...)
	for index, word := range material.tailWords {
		fixedBytes := ios16PayloadTailFixedBytes[index]
		payload = append(payload, ios16PayloadTailFixed[index][:fixedBytes]...)
		payload = append(payload, word[:]...)
	}
	last := len(ios16PayloadTailFixed) - 1
	payload = append(payload, ios16PayloadTailFixed[last][:ios16PayloadTailFixedBytes[last]]...)
	return payload, nil
}
