package airfair

import (
	"encoding/binary"
	"fmt"
	"io"
)

const ios16SemanticEntropyDrawLimit = 1 << 16

// ios16RandomMode7Input is the semantic request boundary after removing the
// daemon's implementation-specific MT state and protected counter pool. The
// semantic reader supplies both the initial counter word and request entropy.
type ios16RandomMode7Input struct {
	selector uint32
	random   io.Reader
}

func fillIOS16Nonzero(random io.Reader, destination []byte) error {
	if random == nil {
		return fmt.Errorf("AirFair entropy reader is nil")
	}
	var sample [256]byte
	written := 0
	draws := 0
	for written < len(destination) {
		requestBytes := len(destination) - written
		if requestBytes > len(sample) {
			requestBytes = len(sample)
		}
		if draws+requestBytes > ios16SemanticEntropyDrawLimit {
			return fmt.Errorf("AirFair nonzero entropy exceeded %d draws", ios16SemanticEntropyDrawLimit)
		}
		if _, err := io.ReadFull(random, sample[:requestBytes]); err != nil {
			return fmt.Errorf("read AirFair entropy: %w", err)
		}
		draws += requestBytes
		for _, value := range sample[:requestBytes] {
			if value == 0 {
				continue
			}
			destination[written] = value
			written++
			if written == len(destination) {
				break
			}
		}
	}
	return nil
}

func generateIOS16SemanticEntropy(random io.Reader) (ios16RetainedEntropy, ios16WordEntropy, error) {
	var retained ios16RetainedEntropy
	var words ios16WordEntropy
	for _, destination := range [][]byte{
		retained.primary[:],
		retained.overwrite[:],
		words.pool[:],
	} {
		if err := fillIOS16Nonzero(random, destination); err != nil {
			return retained, words, err
		}
	}
	for index := range words.words {
		if err := fillIOS16Nonzero(random, words.words[index][:]); err != nil {
			return retained, words, err
		}
	}
	return retained, words, nil
}

func produceRandomIOS16Mode7(input ios16RandomMode7Input) ([]byte, error) {
	if input.random == nil {
		return nil, fmt.Errorf("AirFair entropy reader is nil")
	}
	var counterBytes [4]byte
	if _, err := io.ReadFull(input.random, counterBytes[:]); err != nil {
		return nil, fmt.Errorf("read AirFair epoch counter: %w", err)
	}
	retained, words, err := generateIOS16SemanticEntropy(input.random)
	if err != nil {
		return nil, err
	}
	return produceEntropyIOS16Mode7(ios16EntropyMode7Input{
		selector:     input.selector,
		retained:     retained,
		words:        words,
		epochCounter: ios16PayloadEpochCounter(binary.LittleEndian.Uint32(counterBytes[:])),
	})
}
