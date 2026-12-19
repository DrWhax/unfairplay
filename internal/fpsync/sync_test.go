package fpsync

import "testing"

func TestAuthNumbersAreStrict(t *testing.T) {
	for _, value := range []string{"1", "1,2,3", "10,14,19,32"} {
		if !validAuthNumbers([]byte(value)) {
			t.Fatalf("valid auth list %q rejected", value)
		}
	}
	for _, value := range []string{"", ",1", "1,", "1,,2", "1 2", "one"} {
		if validAuthNumbers([]byte(value)) {
			t.Fatalf("invalid auth list %q accepted", value)
		}
	}
}

func TestThirdPartyAcknowledgementIsMandatory(t *testing.T) {
	result, err := Run(t.Context(), Options{})
	if err == nil || result.Success {
		t.Fatalf("unacknowledged sync = %+v, %v", result, err)
	}
}
