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
