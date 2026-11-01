package airfair

import "testing"

func TestGenerateIOS16RetainedEntropySyntheticControl(t *testing.T) {
	words := twistSyntheticMT19937(syntheticMT19937State(5489))
	state, err := newAirFairEntropyState(words)
	if err != nil {
		t.Fatal(err)
	}
	result, err := generateIOS16RetainedEntropy(state, 599)
	if err != nil {
		t.Fatal(err)
	}
	for index, value := range result.primary {
		if value == 0 {
			t.Fatalf("primary retained entropy byte %d is zero", index)
		}
	}
	for index, value := range result.overwrite {
		if value == 0 {
			t.Fatalf("overwrite retained entropy byte %d is zero", index)
		}
	}
}

func TestGenerateIOS16RetainedEntropyRejectsNilState(t *testing.T) {
	if _, err := generateIOS16RetainedEntropy(nil, 0); err == nil {
		t.Fatal("nil AirFair retained entropy state accepted")
	}
}
