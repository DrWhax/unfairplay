package airfair

import (
	"bytes"
	"testing"
)

func syntheticDecodedEnvelope(bodyBytes, trailerBytes int) ([]byte, []byte) {
	decoded := make([]byte, decodedEnvelopeHeaderSize+bodyBytes+trailerBytes)
	decoded[decodedEnvelopeHeaderSize-1] = byte(uint32(bodyBytes) ^ decodedRequestLengthMask)
	want := make([]byte, bodyBytes)
	for index := range want {
		want[index] = byte(17*index + 29)
		decoded[decodedEnvelopeHeaderSize+index] = want[index] ^ decodedRequestByteMask
	}
	for index := decodedEnvelopeHeaderSize + bodyBytes; index < len(decoded); index++ {
		decoded[index] = byte(9*index + 7)
	}
	return decoded, want
}

func TestExtractRequestFraming(t *testing.T) {
	for _, control := range []struct {
		name         string
		bodyBytes    int
		trailerBytes int
	}{
		{name: "shorter-private-geometry", bodyBytes: 342, trailerBytes: 22},
		{name: "longer-private-geometry", bodyBytes: 344, trailerBytes: 20},
	} {
		t.Run(control.name, func(t *testing.T) {
			decoded, want := syntheticDecodedEnvelope(control.bodyBytes, control.trailerBytes)
			got, err := extractRequest(decodedEnvelope{data: decoded})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("decoded request does not match synthetic body")
			}
			got[0] ^= 0xff
			if decoded[decodedEnvelopeHeaderSize] == got[0] {
				t.Fatal("decoded request aliases the authenticated envelope")
			}
		})
	}
}

func TestExtractRequestRejectsTruncatedEnvelope(t *testing.T) {
	if _, err := extractRequest(decodedEnvelope{data: make([]byte, decodedEnvelopeHeaderSize-1)}); err == nil {
		t.Fatal("short decoded envelope accepted")
	}

	decoded := make([]byte, decodedEnvelopeHeaderSize+341)
	decoded[decodedEnvelopeHeaderSize-1] = byte(uint32(342) ^ decodedRequestLengthMask)
	if _, err := extractRequest(decodedEnvelope{data: decoded}); err == nil {
		t.Fatal("truncated decoded body accepted")
	}
}
