package airfair

import (
	"encoding/hex"
	"testing"
)

func syntheticMode7Producer() mode7Producer {
	var producer mode7Producer
	for index := range producer.prefix {
		producer.prefix[index] = byte(41*index + 17)
	}
	copy(producer.prefix[:4], mode7ProtocolHeader[:])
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
	want, err := hex.DecodeString("00030004b5de07305982abd4fd264f78a1caf31c456e97c0e9123b648db6df08315a83acd5fe275079a2cbf41d466f98c1eaba26518b0684772e31a16eef076095abe41d10e6f72d20ddba27463e498cf25b20f54a8c2376655383a743fe039b8eb228e89139b549c8")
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
	if len(got) != mode7PrefixBytes+35+trailerResultBytes {
		t.Fatalf("mode-7 request has %d bytes", len(got))
	}
}

func TestMode7ProducerRejectsWrongHeader(t *testing.T) {
	producer := syntheticMode7Producer()
	producer.prefix[1] ^= 1
	if _, err := producer.produce(make([]byte, 16), 16); err == nil {
		t.Fatal("unsupported mode-7 header accepted")
	}
}
