package airfair

import "fmt"

const mode7PrefixBytes = 50

var mode7ProtocolHeader = [4]byte{0x00, 0x03, 0x00, 0x04}

type mode7Prefix [mode7PrefixBytes]byte

// mode7Producer composes the recovered semantic stages. Context derivation is
// deliberately separate: callers must supply the retained-session message,
// IV, prefix, padded plaintext workspace, and trailer model.
type mode7Producer struct {
	prefix       mode7Prefix
	message      trailerMD5Message
	iv           coreIV
	trailerModel trailerModel
}

func (producer *mode7Producer) produce(corePlaintext []byte, coreBytes int) ([]byte, error) {
	if [4]byte(producer.prefix[:4]) != mode7ProtocolHeader {
		return nil, fmt.Errorf("AirFair mode-7 prefix has unsupported header %x", producer.prefix[:4])
	}

	key := deriveCoreKey(producer.message)
	core, err := encryptCoreCBC(corePlaintext, coreBytes, key, producer.iv)
	if err != nil {
		return nil, err
	}
	requestWithoutTrailer := make([]byte, 0, mode7PrefixBytes+len(core))
	requestWithoutTrailer = append(requestWithoutTrailer, producer.prefix[:]...)
	requestWithoutTrailer = append(requestWithoutTrailer, core...)
	trailer, err := producer.trailerModel.sum(producer.message, requestWithoutTrailer)
	if err != nil {
		return nil, err
	}
	request := append(requestWithoutTrailer, trailer[:]...)
	return request, nil
}
