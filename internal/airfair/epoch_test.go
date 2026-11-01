package airfair

import "testing"

func TestDeriveIOS16PayloadEpochSyntheticControls(t *testing.T) {
	controls := []struct {
		counter ios16PayloadEpochCounter
		want    ios16PayloadEpoch
	}{
		{counter: 0, want: ios16PayloadEpoch{0xa4, 0x9e, 0x04, 0xfe}},
		{counter: 1, want: ios16PayloadEpoch{0xa4, 0x9e, 0x04, 0xff}},
		{counter: 0x12345678, want: ios16PayloadEpoch{0xb6, 0xd2, 0x5b, 0x76}},
		{counter: 0xffffffff, want: ios16PayloadEpoch{0xa4, 0x9e, 0x04, 0xfd}},
	}
	for _, control := range controls {
		if got := deriveIOS16PayloadEpoch(control.counter); got != control.want {
			t.Fatalf("payload epoch for counter %08x = %x, want %x", uint32(control.counter), got, control.want)
		}
	}
}
