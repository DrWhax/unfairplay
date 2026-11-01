package airfair

import (
	"encoding/binary"
	"fmt"
)

var mode7ProtocolHeader = [4]byte{0x00, 0x03, 0x00, 0x04}

type mode7Prefix []byte

func buildIOS16Mode7Prefix(variable []byte) (mode7Prefix, error) {
	if len(variable) > 0xff {
		return nil, fmt.Errorf("AirFair mode-7 variable prefix has %d bytes, want at most 255", len(variable))
	}
	prefix := make(mode7Prefix, 0, len(mode7ProtocolHeader)+1+len(variable)+4)
	prefix = append(prefix, mode7ProtocolHeader[:]...)
	prefix = append(prefix, byte(len(variable)))
	prefix = append(prefix, variable...)
	var suffix [4]byte
	binary.BigEndian.PutUint32(suffix[:], 6)
	prefix = append(prefix, suffix[:]...)
	return prefix, nil
}

// mode7Producer composes the recovered semantic stages. Context derivation is
// deliberately separate: callers must supply the retained-session message,
// IV, prefix, padded plaintext workspace, and trailer model.
type mode7Producer struct {
	prefix       mode7Prefix
	message      trailerMD5Message
	iv           coreIV
	trailerModel trailerModel
}

type ios16Mode7Input struct {
	selector uint32
	variable []byte
	payload  []byte
	tag      state16Block
}

type ios16StructuredMode7Input struct {
	selector uint32
	variable []byte
	payload  ios16PayloadMaterial
	tag      state16Block
}

type ios16EntropyMode7Input struct {
	selector     uint32
	retained     ios16RetainedEntropy
	words        ios16WordEntropy
	epochCounter ios16PayloadEpochCounter
}

func produceEntropyIOS16Mode7(input ios16EntropyMode7Input) ([]byte, error) {
	selections := deriveIOS16WordSelections(input.words)
	remainder := deriveIOS16PayloadRemainder(input.words, deriveIOS16PayloadEpoch(input.epochCounter))
	payload, tag, err := deriveIOS16PayloadMaterial(input.retained, selections.payloadVariableBytes, remainder)
	if err != nil {
		return nil, err
	}
	return produceStructuredIOS16Mode7(ios16StructuredMode7Input{
		selector: input.selector,
		variable: selections.prefixVariable,
		payload:  payload,
		tag:      tag,
	})
}

func produceStructuredIOS16Mode7(input ios16StructuredMode7Input) ([]byte, error) {
	payload, err := buildIOS16Payload(input.payload)
	if err != nil {
		return nil, err
	}
	return produceIOS16Mode7(ios16Mode7Input{
		selector: input.selector,
		variable: input.variable,
		payload:  payload,
		tag:      input.tag,
	})
}

func produceIOS16Mode7(input ios16Mode7Input) ([]byte, error) {
	prefix, err := buildIOS16Mode7Prefix(input.variable)
	if err != nil {
		return nil, err
	}
	message, err := deriveIOS16TrailerMessageFromVariableSource(input.variable)
	if err != nil {
		return nil, err
	}
	workspace, err := buildIOS16CoreWorkspace(input.selector, input.payload, input.tag)
	if err != nil {
		return nil, err
	}
	producer := mode7Producer{
		prefix:       prefix,
		message:      message,
		trailerModel: ios16TrailerModel(),
	}
	return producer.produce(workspace, len(workspace))
}

func (producer *mode7Producer) produce(corePlaintext []byte, coreBytes int) ([]byte, error) {
	if len(producer.prefix) < len(mode7ProtocolHeader)+1+4 {
		return nil, fmt.Errorf("AirFair mode-7 prefix has invalid length %d", len(producer.prefix))
	}
	if [4]byte(producer.prefix[:4]) != mode7ProtocolHeader {
		return nil, fmt.Errorf("AirFair mode-7 prefix has unsupported header %x", producer.prefix[:4])
	}
	variableBytes := int(producer.prefix[4])
	if len(producer.prefix) != len(mode7ProtocolHeader)+1+variableBytes+4 || binary.BigEndian.Uint32(producer.prefix[len(producer.prefix)-4:]) != 6 {
		return nil, fmt.Errorf("AirFair mode-7 prefix has unsupported geometry")
	}

	key := deriveCoreKey(producer.message)
	core, err := encryptCoreCBC(corePlaintext, coreBytes, key, producer.iv)
	if err != nil {
		return nil, err
	}
	requestWithoutTrailer := make([]byte, 0, len(producer.prefix)+len(core))
	requestWithoutTrailer = append(requestWithoutTrailer, producer.prefix...)
	requestWithoutTrailer = append(requestWithoutTrailer, core...)
	trailer, err := producer.trailerModel.sum(producer.message, requestWithoutTrailer)
	if err != nil {
		return nil, err
	}
	request := append(requestWithoutTrailer, trailer[:]...)
	return request, nil
}
