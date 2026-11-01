package airfair

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func syntheticIOS16EntropyBytes() []byte {
	result := make([]byte, 0, len(ios16RetainedEntropy{}.primary)+len(ios16RetainedEntropy{}.overwrite)+ios16PrefixPoolBytes+4*ios16PayloadEntropyWords+128)
	for index := 0; len(result) < cap(result); index++ {
		if index%17 == 0 {
			result = append(result, 0)
			continue
		}
		result = append(result, byte(index%255+1))
	}
	return result
}

func TestGenerateIOS16SemanticEntropyRejectsZeroBytes(t *testing.T) {
	retained, words, err := generateIOS16SemanticEntropy(bytes.NewReader(syntheticIOS16EntropyBytes()))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range map[string][]byte{
		"primary":   retained.primary[:],
		"overwrite": retained.overwrite[:],
		"pool":      words.pool[:],
	} {
		if bytes.IndexByte(values, 0) >= 0 {
			t.Fatalf("semantic %s entropy contains zero", name)
		}
	}
	for index, word := range words.words {
		if bytes.IndexByte(word[:], 0) >= 0 {
			t.Fatalf("semantic payload word %d contains zero", index)
		}
	}
}

func TestProduceRandomIOS16Mode7MatchesTypedEntropy(t *testing.T) {
	data := syntheticIOS16EntropyBytes()
	reader := bytes.NewReader(data)
	var counterBytes [4]byte
	if _, err := io.ReadFull(reader, counterBytes[:]); err != nil {
		t.Fatal(err)
	}
	counter := ios16PayloadEpochCounter(binary.LittleEndian.Uint32(counterBytes[:]))
	retained, words, err := generateIOS16SemanticEntropy(reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := produceEntropyIOS16Mode7(ios16EntropyMode7Input{
		selector:     110103,
		retained:     retained,
		words:        words,
		epochCounter: counter,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := produceRandomIOS16Mode7(ios16RandomMode7Input{
		selector: 110103,
		random:   bytes.NewReader(data),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("random semantic request = %x, want %x", got, want)
	}
}

func TestGenerateIOS16SemanticEntropyRejectsMissingReader(t *testing.T) {
	if _, _, err := generateIOS16SemanticEntropy(nil); err == nil {
		t.Fatal("nil semantic entropy reader accepted")
	}
	if _, _, err := generateIOS16SemanticEntropy(bytes.NewReader(nil)); err == nil {
		t.Fatal("short semantic entropy reader accepted")
	}
}
