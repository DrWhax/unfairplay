package airfair

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func syntheticMode7Producer() mode7Producer {
	var producer mode7Producer
	producer.prefix = make(mode7Prefix, 50)
	for index := range producer.prefix {
		producer.prefix[index] = byte(41*index + 17)
	}
	copy(producer.prefix[:4], mode7ProtocolHeader[:])
	producer.prefix[4] = byte(len(producer.prefix) - 9)
	clear(producer.prefix[len(producer.prefix)-4:])
	producer.prefix[len(producer.prefix)-1] = 6
	for index := range producer.message {
		producer.message[index] = byte(13*index + 7)
	}
	for index := range producer.iv {
		producer.iv[index] = byte(23*index + 9)
	}
	for index := range producer.trailerModel.digestMask {
		producer.trailerModel.digestMask[index] = byte(17*index + 3)
	}
	for index := range producer.trailerModel.innerPrefix {
		producer.trailerModel.innerPrefix[index] = byte(29*index + 11)
	}
	for index := range producer.trailerModel.outerHeadMask {
		producer.trailerModel.outerHeadMask[index] = byte(37*index + 2)
	}
	for index := range producer.trailerModel.outerTail {
		producer.trailerModel.outerTail[index] = byte(31*index + 5)
	}
	return producer
}

func TestMode7ProducerSyntheticControl(t *testing.T) {
	producer := syntheticMode7Producer()
	plaintext := make([]byte, 48)
	for index := range plaintext {
		plaintext[index] = byte(31*index + 5)
	}
	want, err := hex.DecodeString("0003000429de07305982abd4fd264f78a1caf31c456e97c0e9123b648db6df08315a83acd5fe275079a2cbf41d4600000006ba26518b0684772e31a16eef076095abe41d10e6f72d20ddba27463e498cf25b20f54a6645800420d80bab2c0fcb8b585751ab239f4261")
	if err != nil {
		t.Fatal(err)
	}
	got, err := producer.produce(plaintext, 35)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("mode-7 request = %x, want %x", got, want)
	}
	if len(got) != len(producer.prefix)+35+trailerResultBytes {
		t.Fatalf("mode-7 request has %d bytes", len(got))
	}
}

func TestBuildIOS16Mode7Prefix(t *testing.T) {
	variable := make([]byte, 27)
	for index := range variable {
		variable[index] = byte(19*index + 3)
	}
	prefix, err := buildIOS16Mode7Prefix(variable)
	if err != nil {
		t.Fatal(err)
	}
	if len(prefix) != len(variable)+9 || prefix[4] != byte(len(variable)) {
		t.Fatalf("mode-7 prefix has invalid geometry: %x", prefix)
	}
	if string(prefix[5:5+len(variable)]) != string(variable) {
		t.Fatal("mode-7 prefix did not preserve variable source")
	}
	if binary.BigEndian.Uint32(prefix[len(prefix)-4:]) != 6 {
		t.Fatalf("mode-7 prefix suffix = %x", prefix[len(prefix)-4:])
	}
}

func TestProduceIOS16Mode7SyntheticControl(t *testing.T) {
	input := ios16Mode7Input{
		selector: 110103,
		variable: make([]byte, 27),
		payload:  make([]byte, 43),
	}
	for index := range input.variable {
		input.variable[index] = byte(17*index + 3)
	}
	for index := range input.payload {
		input.payload[index] = byte(23*index + 5)
	}
	for index := range input.tag {
		input.tag[index] = byte(31*index + 7)
	}
	request, err := produceIOS16Mode7(input)
	if err != nil {
		t.Fatal(err)
	}
	prefixBytes := 9 + len(input.variable)
	workspace, err := buildIOS16CoreWorkspace(input.selector, input.payload, input.tag)
	if err != nil {
		t.Fatal(err)
	}
	if len(request) != prefixBytes+len(workspace)+trailerResultBytes {
		t.Fatalf("iOS 16 mode-7 request has %d bytes", len(request))
	}
	if string(request[5:5+len(input.variable)]) != string(input.variable) {
		t.Fatal("iOS 16 mode-7 request did not preserve variable prefix")
	}
}

func TestProduceStructuredIOS16Mode7SyntheticControl(t *testing.T) {
	input := ios16StructuredMode7Input{
		selector: 110103,
		variable: make([]byte, 27),
		payload:  syntheticIOS16PayloadMaterial(16),
	}
	for index := range input.variable {
		input.variable[index] = byte(17*index + 3)
	}
	for index := range input.tag {
		input.tag[index] = byte(31*index + 7)
	}
	payload, err := buildIOS16Payload(input.payload)
	if err != nil {
		t.Fatal(err)
	}
	want, err := produceIOS16Mode7(ios16Mode7Input{
		selector: input.selector,
		variable: input.variable,
		payload:  payload,
		tag:      input.tag,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := produceStructuredIOS16Mode7(input)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("structured iOS 16 request = %x, want %x", got, want)
	}
}

func TestProduceEntropyIOS16Mode7SyntheticControl(t *testing.T) {
	var input ios16EntropyMode7Input
	input.selector = 110103
	for index := range input.retained.primary {
		input.retained.primary[index] = byte(17*index + 3)
	}
	for index := range input.retained.overwrite {
		input.retained.overwrite[index] = byte(19*index + 5)
	}
	for index := range input.words.pool {
		input.words.pool[index] = byte(23*index + 7)
	}
	input.words.pool[0] = 98
	input.words.pool[1] = 24
	for word := range input.words.words {
		for index := range input.words.words[word] {
			input.words.words[word][index] = byte(29*word + 31*index + 11)
		}
	}
	input.payload.lead = 0x23
	for index := range input.payload.nonce0 {
		input.payload.nonce0[index] = byte(37*index + 13)
	}
	for index := range input.payload.nonce1 {
		input.payload.nonce1[index] = byte(41*index + 17)
		input.payload.nonce2[index] = byte(43*index + 19)
		input.payload.stateHead[index] = byte(47*index + 23)
	}
	for word := range input.payload.tailWords {
		for index := range input.payload.tailWords[word] {
			input.payload.tailWords[word][index] = byte(53*word + 59*index + 29)
		}
	}
	request, err := produceEntropyIOS16Mode7(input)
	if err != nil {
		t.Fatal(err)
	}
	selections := deriveIOS16WordSelections(input.words)
	if string(request[5:5+len(selections.prefixVariable)]) != string(selections.prefixVariable) {
		t.Fatal("entropy mode-7 request did not preserve its derived prefix variable")
	}
}

func TestMode7ProducerRejectsWrongHeader(t *testing.T) {
	producer := syntheticMode7Producer()
	producer.prefix[1] ^= 1
	if _, err := producer.produce(make([]byte, 16), 16); err == nil {
		t.Fatal("unsupported mode-7 header accepted")
	}
}
