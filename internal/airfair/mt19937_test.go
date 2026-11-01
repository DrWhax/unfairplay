package airfair

import "testing"

func TestTemperMT19937SyntheticControls(t *testing.T) {
	controls := [...]struct {
		input uint32
		want  uint32
	}{
		{input: 0, want: 0},
		{input: 0x12345678, want: 0x2b7e4a2d},
		{input: 0xdeadbeef, want: 0xe016575d},
		{input: 0xffffffff, want: 0x6fe01bf8},
	}
	for _, control := range controls {
		if got := temperMT19937(control.input); got != control.want {
			t.Fatalf("MT temper(%08x) = %08x, want %08x", control.input, got, control.want)
		}
	}
}
