package airfair

import (
	"crypto/sha1" // #nosec G505 -- exact AirFair protocol compatibility transform.
	"fmt"
)

const (
	trailerMD5MessageBytes  = 48
	trailerDigestBytes      = coreKeyBytes
	trailerInnerPrefixBytes = 48
	trailerOuterPrefixBytes = 64
	trailerResultBytes      = sha1.Size

	minimumMode7RequestPrefixBytes = 50
)

type trailerMD5Message [trailerMD5MessageBytes]byte
type trailerDigest [trailerResultBytes]byte

// trailerModel contains the retained-context material surrounding AirFair's
// standard MD5 and nested SHA-1 operations. The model is data, not protected
// instructions or a recovered control-flow graph.
type trailerModel struct {
	digestMask    [trailerDigestBytes]byte
	innerPrefix   [trailerInnerPrefixBytes]byte
	outerHeadMask [coreKeyBytes]byte
	outerTail     [trailerOuterPrefixBytes - coreKeyBytes]byte
}

func ios16TrailerModel() trailerModel {
	model := trailerModel{
		digestMask: [trailerDigestBytes]byte{
			0x40, 0xfe, 0x6d, 0xf4, 0xa3, 0x3b, 0xf1, 0xf1,
			0xb9, 0x01, 0x05, 0x84, 0x60, 0x35, 0xa6, 0x85,
		},
		outerHeadMask: [coreKeyBytes]byte{
			0x2a, 0x94, 0x07, 0x9e, 0xc9, 0x51, 0x9b, 0x9b,
			0xd3, 0x6b, 0x6f, 0xee, 0x0a, 0x5f, 0xcc, 0xef,
		},
	}
	for index := range model.innerPrefix {
		model.innerPrefix[index] = 0x36
		model.outerTail[index] = 0x5c
	}
	return model
}

// sum reproduces the semantic mode-7 trailer construction:
//
//	digest = MD5(message)
//	inner = SHA1((digest XOR digestMask) || innerPrefix || requestWithoutTrailer)
//	result = SHA1(outerPrefix || inner)
//
// requestWithoutTrailer contains the 50-byte mode-7 prefix followed by its
// variable-length core. The returned digest is the request's final 20 bytes.
func (model *trailerModel) sum(message trailerMD5Message, requestWithoutTrailer []byte) (trailerDigest, error) {
	if len(requestWithoutTrailer) < minimumMode7RequestPrefixBytes || len(requestWithoutTrailer) > maximumTransportEnvelopeBytes-trailerResultBytes {
		return trailerDigest{}, fmt.Errorf("AirFair request before trailer has invalid length %d", len(requestWithoutTrailer))
	}

	digest := deriveCoreKey(message)
	var maskedDigest [trailerDigestBytes]byte
	for index, value := range digest {
		maskedDigest[index] = value ^ model.digestMask[index]
	}

	innerHash := sha1.New() // #nosec G401 -- exact AirFair protocol transform.
	_, _ = innerHash.Write(maskedDigest[:])
	_, _ = innerHash.Write(model.innerPrefix[:])
	_, _ = innerHash.Write(requestWithoutTrailer)
	inner := innerHash.Sum(nil)

	outerHash := sha1.New() // #nosec G401 -- exact AirFair protocol transform.
	var outerHead [coreKeyBytes]byte
	for index, value := range digest {
		outerHead[index] = value ^ model.outerHeadMask[index]
	}
	_, _ = outerHash.Write(outerHead[:])
	_, _ = outerHash.Write(model.outerTail[:])
	_, _ = outerHash.Write(inner)
	var result trailerDigest
	copy(result[:], outerHash.Sum(nil))
	return result, nil
}
