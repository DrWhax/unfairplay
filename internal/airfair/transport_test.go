package airfair

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

func syntheticTransportCiphertext(t *testing.T, bodyBytes, trailerBytes int, key transportKey, iv transportIV) ([]byte, []byte) {
	t.Helper()
	decoded, want := syntheticDecodedEnvelope(bodyBytes, trailerBytes)
	if len(decoded)%aes.BlockSize != 0 {
		t.Fatalf("synthetic decoded envelope has unaligned length %d", len(decoded))
	}
	plaintext := make([]byte, len(decoded))
	for index := range decoded {
		plaintext[index] = decoded[index] ^ decodedRequestByteMask
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(ciphertext, plaintext)
	return ciphertext, want
}

func TestDecodeTransportRequest(t *testing.T) {
	key := transportKey{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	iv := transportIV{0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f}

	for _, control := range []struct {
		name         string
		bodyBytes    int
		trailerBytes int
	}{
		{name: "342-byte-body", bodyBytes: 342, trailerBytes: 22},
		{name: "344-byte-body", bodyBytes: 344, trailerBytes: 20},
	} {
		t.Run(control.name, func(t *testing.T) {
			ciphertext, want := syntheticTransportCiphertext(t, control.bodyBytes, control.trailerBytes, key, iv)
			got, err := decodeRequest(ciphertext, key, iv)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("decoded transport request does not match synthetic request")
			}
		})
	}
}

func TestDecodeTransportRejectsInvalidGeometry(t *testing.T) {
	for _, ciphertext := range [][]byte{
		nil,
		make([]byte, aes.BlockSize-1),
		make([]byte, maximumTransportEnvelopeBytes+aes.BlockSize),
	} {
		if _, err := decodeTransport(ciphertext, transportKey{}, transportIV{}); err == nil {
			t.Fatalf("accepted transport ciphertext with %d bytes", len(ciphertext))
		}
	}
}
