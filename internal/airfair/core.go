package airfair

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" // #nosec G501 -- exact AirFair protocol compatibility transform.
	"fmt"
)

const coreKeyBytes = md5.Size

type coreKey [coreKeyBytes]byte
type coreIV [aes.BlockSize]byte

// deriveCoreKey is the semantic retained-session key derivation shared by the
// mode-7 core cipher and request trailer.
func deriveCoreKey(message trailerMD5Message) coreKey {
	return md5.Sum(message[:]) // #nosec G401 -- exact AirFair protocol transform.
}

// encryptCoreCBC encrypts the block-aligned producer workspace and returns the
// requested ciphertext prefix. Native controls generate a complete final AES
// block even when the semantic core length ends in a partial block.
func encryptCoreCBC(plaintext []byte, outputBytes int, key coreKey, iv coreIV) ([]byte, error) {
	if len(plaintext) == 0 || len(plaintext) > maximumTransportEnvelopeBytes || len(plaintext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("AirFair core plaintext has invalid length %d", len(plaintext))
	}
	if outputBytes <= 0 || outputBytes > len(plaintext) {
		return nil, fmt.Errorf("AirFair core output length %d is outside %d-byte workspace", outputBytes, len(plaintext))
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create AirFair core cipher: %w", err)
	}
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(ciphertext, plaintext)
	return append([]byte(nil), ciphertext[:outputBytes]...), nil
}
