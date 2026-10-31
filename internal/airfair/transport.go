package airfair

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

const maximumTransportEnvelopeBytes = 1 << 20

type transportKey [aes.BlockSize]byte
type transportIV [aes.BlockSize]byte

// decodeTransport authenticates no data by itself. Callers must obtain key and
// IV material from the recovered retained-context derivation before invoking
// this AES-CBC stage.
func decodeTransport(ciphertext []byte, key transportKey, iv transportIV) (decodedEnvelope, error) {
	if len(ciphertext) == 0 || len(ciphertext) > maximumTransportEnvelopeBytes || len(ciphertext)%aes.BlockSize != 0 {
		return decodedEnvelope{}, fmt.Errorf("AirFair transport ciphertext has invalid length %d", len(ciphertext))
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return decodedEnvelope{}, fmt.Errorf("create AirFair transport cipher: %w", err)
	}
	decoded := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(decoded, ciphertext)
	for index := range decoded {
		decoded[index] ^= decodedRequestByteMask
	}
	return decodedEnvelope{data: decoded}, nil
}

func decodeRequest(ciphertext []byte, key transportKey, iv transportIV) ([]byte, error) {
	envelope, err := decodeTransport(ciphertext, key, iv)
	if err != nil {
		return nil, err
	}
	return extractRequest(envelope)
}
