package airfair

import "testing"

func TestMixIOS16PayloadWordSyntheticControls(t *testing.T) {
	controls := [...]struct {
		input [4]byte
		want  uint32
	}{
		{input: [4]byte{0x00, 0x01, 0x02, 0x03}, want: 0x5217085f},
		{input: [4]byte{0xde, 0xad, 0xbe, 0xef}, want: 0x3ed3b53d},
		{input: [4]byte{0xff, 0xff, 0xff, 0xff}, want: 0x4f15075e},
	}
	for _, control := range controls {
		if got := mixIOS16PayloadWord(control.input); got != control.want {
			t.Fatalf("payload word mix(%x) = %08x, want %08x", control.input, got, control.want)
		}
	}
}

func TestDeriveIOS16PayloadRemainderSyntheticControl(t *testing.T) {
	var entropy ios16WordEntropy
	for word := range entropy.words {
		for index := range entropy.words[word] {
			entropy.words[word][index] = byte(23*word + 29*index + 7)
		}
	}
	state := ios16PayloadStateRemainder{lead: 0x23, stateHead: [4]byte{3, 5, 7, 11}}
	got := deriveIOS16PayloadRemainder(entropy, state)
	if got.lead != state.lead || got.stateHead != state.stateHead {
		t.Fatal("payload remainder did not preserve external state")
	}
	if got.nonce0 != [3]byte{0x12, 0x40, 0x79} {
		t.Fatalf("payload nonce0 = %x", got.nonce0)
	}
	if got.nonce1 != [4]byte{0x00, 0x58, 0x3b, 0x1e} {
		t.Fatalf("payload nonce1 = %x", got.nonce1)
	}
	if got.nonce2 != [4]byte{0x33, 0xd4, 0x8d, 0x74} {
		t.Fatalf("payload nonce2 = %x", got.nonce2)
	}
	wantTail := [7][4]byte{
		{0x0f, 0x0c, 0xd2, 0x99},
		{0x0d, 0x3b, 0x00, 0xc7},
		{0x1d, 0xa4, 0xbb, 0xd4},
		{0x09, 0x97, 0x5d, 0x23},
		{0x0f, 0xc5, 0x8b, 0x51},
		{0x13, 0xe7, 0x72, 0xfe},
		{0x18, 0x87, 0x9e, 0xb4},
	}
	if got.tailWords != wantTail {
		t.Fatalf("payload tail words = %x", got.tailWords)
	}
}

func TestDeriveIOS16PayloadRemainderPacksVariableLength(t *testing.T) {
	var entropy ios16WordEntropy
	entropy.words[1] = [4]byte{0x1e, 0x3b, 0x58, 0x75}
	controls := [...]struct {
		variableBytes byte
		want          [4]byte
	}{
		{variableBytes: 0, want: [4]byte{0x00, 0x58, 0x3b, 0x1e}},
		{variableBytes: 11, want: [4]byte{0x25, 0x83, 0xb1, 0xeb}},
		{variableBytes: 16, want: [4]byte{0x2b, 0x07, 0x63, 0xd0}},
		{variableBytes: 24, want: [4]byte{0x2b, 0x07, 0x63, 0xd8}},
	}
	for _, control := range controls {
		entropy.pool[1] = control.variableBytes
		got := deriveIOS16PayloadRemainder(entropy, ios16PayloadStateRemainder{})
		if got.nonce1 != control.want {
			t.Fatalf("payload nonce1 for length %d = %x, want %x", control.variableBytes, got.nonce1, control.want)
		}
	}
}
