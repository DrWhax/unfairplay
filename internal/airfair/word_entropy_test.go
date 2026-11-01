package airfair

import "testing"

func TestGenerateIOS16WordEntropySyntheticControl(t *testing.T) {
	words := twistSyntheticMT19937(syntheticMT19937State(5489))
	state, err := newAirFairEntropyState(words)
	if err != nil {
		t.Fatal(err)
	}
	result, err := generateIOS16WordEntropy(state, 48)
	if err != nil {
		t.Fatal(err)
	}
	for index, value := range result.pool {
		if value == 0 {
			t.Fatalf("prefix pool byte %d is zero", index)
		}
	}
	for word := range result.words {
		for index, value := range result.words[word] {
			if value == 0 {
				t.Fatalf("payload entropy word %d byte %d is zero", word, index)
			}
		}
	}
}

func TestGenerateIOS16WordEntropyRejectsNilState(t *testing.T) {
	if _, err := generateIOS16WordEntropy(nil, 0); err == nil {
		t.Fatal("nil AirFair word entropy state accepted")
	}
}

func TestDeriveIOS16WordSelectionsSyntheticControls(t *testing.T) {
	controls := [...]struct {
		pool0            byte
		pool1            byte
		wantOffset       int
		wantPrefixBytes  int
		wantPayloadBytes int
	}{
		{pool0: 0, pool1: 0, wantOffset: 0, wantPrefixBytes: 17, wantPayloadBytes: 0},
		{pool0: 98, pool1: 24, wantOffset: 98, wantPrefixBytes: 31, wantPayloadBytes: 24},
		{pool0: 255, pool1: 255, wantOffset: 57, wantPrefixBytes: 20, wantPayloadBytes: 5},
	}
	for _, control := range controls {
		var entropy ios16WordEntropy
		for index := range entropy.pool {
			entropy.pool[index] = byte(13*index + 7)
		}
		entropy.pool[0] = control.pool0
		entropy.pool[1] = control.pool1
		got := deriveIOS16WordSelections(entropy)
		if len(got.prefixVariable) != control.wantPrefixBytes {
			t.Fatalf("prefix variable has %d bytes, want %d", len(got.prefixVariable), control.wantPrefixBytes)
		}
		if got.payloadVariableBytes != control.wantPayloadBytes {
			t.Fatalf("payload variable length = %d, want %d", got.payloadVariableBytes, control.wantPayloadBytes)
		}
		source := append(append([]byte(nil), entropy.pool[:]...), ios16PrefixPoolTail[:]...)
		if string(got.prefixVariable) != string(source[control.wantOffset:control.wantOffset+control.wantPrefixBytes]) {
			t.Fatal("prefix variable selected the wrong source slice")
		}
	}
}
