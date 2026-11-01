package airfair

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" // #nosec G501 -- exact AirFair protocol compatibility transform.
	"encoding/binary"
	"fmt"
)

const coreKeyBytes = md5.Size

type coreKey [coreKeyBytes]byte
type coreIV [aes.BlockSize]byte

var ios16CoreFixedTail = [72]byte{
	0x00, 0x00, 0x00, 0x00, 0xb0, 0xc3, 0xc2, 0xb0,
	0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01,
	0x00, 0x00, 0x01, 0x2c, 0x00, 0x00, 0x00, 0x02,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x69, 0x5c, 0x29, 0x37,
	0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01,
	0x00, 0x00, 0x01, 0x2c, 0x00, 0x00, 0x00, 0x05,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06,
	0x00, 0x00, 0x01, 0x4a, 0x00, 0x00, 0x00, 0x00,
}

// buildIOS16CoreWorkspace returns the block-aligned CBC input representation.
// Its first block is the already-XORed initial AES input, so callers encrypt
// the result with an all-zero IV. This preserves the exact standard CBC result
// without inventing an arbitrary split between the private P0 and IV values.
func buildIOS16CoreWorkspace(selector uint32, payload []byte, tag state16Block) ([]byte, error) {
	const fixedBytes = 16 + 8 + aes.BlockSize + len(ios16CoreFixedTail)
	if len(payload) > maximumTransportEnvelopeBytes-fixedBytes || uint64(len(payload)) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("AirFair core payload has invalid length %d", len(payload))
	}
	semanticBytes := fixedBytes + len(payload)
	workspaceBytes := (semanticBytes + aes.BlockSize - 1) &^ (aes.BlockSize - 1)
	workspace := make([]byte, workspaceBytes)
	copy(workspace[:4], []byte{0xa5, 0x42, 0x99, 0x13})
	binary.BigEndian.PutUint32(workspace[4:8], selector^0x878e27a1)
	copy(workspace[8:16], []byte{0xa6, 0x38, 0xa2, 0x4e, 0x7b, 0x4b, 0xaa, 0xca})
	binary.BigEndian.PutUint32(workspace[16:20], 7)
	binary.BigEndian.PutUint32(workspace[20:24], uint32(len(payload)))
	cursor := 24
	copy(workspace[cursor:], payload)
	cursor += len(payload)
	copy(workspace[cursor:], tag[:])
	cursor += len(tag)
	copy(workspace[cursor:], ios16CoreFixedTail[:])
	return workspace, nil
}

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
