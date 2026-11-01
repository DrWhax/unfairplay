package airfair

import (
	"encoding/hex"
	"math/bits"
	"testing"
)

func syntheticState16Model() state16Model {
	var model state16Model
	for index := range model.key {
		model.key[index] = byte(11*index + 7)
	}
	for position := range model.inputEncoding {
		inputMask := byte(17*position + 3)
		outputMask := byte(29*position + 9)
		rotation := (position % 7) + 1
		for value := 0; value < state16ByteValues; value++ {
			model.inputEncoding[position][value] = byte(value) ^ inputMask
			model.outputEncoding[position][value] = bits.RotateLeft8(byte(value), rotation) ^ outputMask
		}
	}
	return model
}

func syntheticState16Input() state16Block {
	var input state16Block
	for index := range input {
		input[index] = byte(19*index + 5)
	}
	return input
}

func TestState16ModelSyntheticControl(t *testing.T) {
	want, err := hex.DecodeString("e94ba12723631151067b5c2cf4fcea96")
	if err != nil {
		t.Fatal(err)
	}
	model := syntheticState16Model()
	got, err := model.apply(syntheticState16Input())
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:]) != string(want) {
		t.Fatalf("state16 source = %x, want %x", got, want)
	}
}

func TestState16InputModelSyntheticControl(t *testing.T) {
	var model state16InputModel
	for index := range model.xorMask {
		model.xorMask[index] = byte(7*index + 5)
	}
	want, err := hex.DecodeString("796d415d093521c5d98df1fdc9e51135")
	if err != nil {
		t.Fatal(err)
	}
	got := model.apply(syntheticState16Input())
	if string(got[:]) != string(want) {
		t.Fatalf("state16 external input = %x, want %x", got, want)
	}
}

func TestTrailerMessageModelSyntheticControl(t *testing.T) {
	model := trailerMessageModel{source: syntheticState16Model()}
	for index := range model.head {
		model.sourceInput.xorMask[index] = byte(7*index + 5)
		model.head[index] = byte(13*index + 3)
		model.stateMask[index] = byte(23*index + 11)
		model.tail[index] = byte(31*index + 17)
	}
	want, err := hex.DecodeString("03101d2a3744515e6b7885929facb9c6fe4fbe3226a8ae395ad3cdbd7c32e14411304f6e8daccbea0928476685a4c3e2")
	if err != nil {
		t.Fatal(err)
	}
	got, err := model.derive(syntheticState16Input())
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:]) != string(want) {
		t.Fatalf("trailer message = %x, want %x", got, want)
	}
}

func TestIOS16TrailerMessageModelBuildConstants(t *testing.T) {
	model := ios16TrailerMessageModel()
	for position := range model.source.inputEncoding {
		for value := 0; value < state16ByteValues; value++ {
			if got, want := model.source.inputEncoding[position][value], byte(value)^0x79; got != want {
				t.Fatalf("input encoding %d[%d] = %x, want %x", position, value, got, want)
			}
			if got, want := model.source.outputEncoding[position][value], byte(value)^model.stateMask[position]; got != want {
				t.Fatalf("output encoding %d[%d] = %x, want %x", position, value, got, want)
			}
		}
	}
}

func TestDeriveIOS16TrailerMessageFromCyclicSourceSyntheticControl(t *testing.T) {
	cyclic := make([]byte, 67)
	for index := range cyclic {
		cyclic[index] = byte(29*index + 11)
	}
	want, err := hex.DecodeString("d76d477d8e068d7778b4c50be5b7b41e509a444d0f1e2ae6c47b0a08a8227577fdd456283edb797ec931a1edd379172c")
	if err != nil {
		t.Fatal(err)
	}
	got, err := deriveIOS16TrailerMessageFromCyclicSource(cyclic)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:]) != string(want) {
		t.Fatalf("iOS 16 trailer message = %x, want %x", got, want)
	}
}

func TestState16ModelRejectsNonPermutationEncoding(t *testing.T) {
	controls := []struct {
		name   string
		mutate func(*state16Model)
	}{
		{
			name: "input",
			mutate: func(model *state16Model) {
				model.inputEncoding[3][1] = model.inputEncoding[3][0]
			},
		},
		{
			name: "output",
			mutate: func(model *state16Model) {
				model.outputEncoding[9][1] = model.outputEncoding[9][0]
			},
		},
	}
	for _, control := range controls {
		t.Run(control.name, func(t *testing.T) {
			model := syntheticState16Model()
			control.mutate(&model)
			if _, err := model.apply(syntheticState16Input()); err == nil {
				t.Fatal("non-permutation state16 encoding accepted")
			}
		})
	}
}
