package airfair

import (
	"bytes"
	"testing"
)

func TestGenerateIOS16RequestMatchesSemanticProducer(t *testing.T) {
	data := syntheticIOS16EntropyBytes()
	want, err := produceRandomIOS16Mode7(ios16RandomMode7Input{
		selector: IOS16Mode7Selector,
		random:   bytes.NewReader(data),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := GenerateIOS16Request(IOS16RequestOptions{
		Selector: IOS16Mode7Selector,
		Random:   bytes.NewReader(data),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("public semantic request = %x, want %x", got, want)
	}
}

func TestGenerateIOS16RequestRejectsUnvalidatedSelector(t *testing.T) {
	for _, selector := range []uint32{0, IOS16Mode7Selector + 1} {
		if _, err := GenerateIOS16Request(IOS16RequestOptions{
			Selector: selector,
			Random:   bytes.NewReader(syntheticIOS16EntropyBytes()),
		}); err == nil {
			t.Fatalf("selector %d was accepted", selector)
		}
	}
}
