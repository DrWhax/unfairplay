package airfair

import "fmt"

const (
	decodedEnvelopeHeaderSize = 20
	decodedRequestLengthMask  = uint32(0x131)
	decodedRequestByteMask    = byte(0x31)
)

// decodedEnvelope is deliberately unexported. A future transport decoder must
// authenticate the native envelope before constructing this value.
type decodedEnvelope struct {
	data []byte
}

// extractRequest removes the authenticated transport framing and converts the
// protected byte representation into afsync.rq bytes.
func extractRequest(envelope decodedEnvelope) ([]byte, error) {
	if len(envelope.data) < decodedEnvelopeHeaderSize {
		return nil, fmt.Errorf("decoded AirFair envelope has %d bytes, want at least %d", len(envelope.data), decodedEnvelopeHeaderSize)
	}

	bodyBytes := int(uint32(envelope.data[decodedEnvelopeHeaderSize-1]) ^ decodedRequestLengthMask)
	bodyStart := decodedEnvelopeHeaderSize
	bodyEnd := bodyStart + bodyBytes
	if bodyEnd < bodyStart || bodyEnd > len(envelope.data) {
		return nil, fmt.Errorf("decoded AirFair body has %d bytes outside %d-byte envelope", bodyBytes, len(envelope.data))
	}

	request := make([]byte, bodyBytes)
	for index, value := range envelope.data[bodyStart:bodyEnd] {
		request[index] = value ^ decodedRequestByteMask
	}
	return request, nil
}
