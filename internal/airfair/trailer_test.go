package airfair

import (
	"encoding/hex"
	"testing"
)

func TestTrailerModelSyntheticControl(t *testing.T) {
	var model trailerModel
	var message trailerMD5Message
	for index := range message {
		message[index] = byte(13*index + 7)
	}
	for index := range model.digestMask {
		model.digestMask[index] = byte(17*index + 3)
	}
	for index := range model.innerPrefix {
		model.innerPrefix[index] = byte(29*index + 11)
	}
	for index := range model.outerPrefix {
		model.outerPrefix[index] = byte(31*index + 5)
	}
	request := make([]byte, 322)
	for index := range request {
		request[index] = byte(19*index + 23)
	}

	want, err := hex.DecodeString("57dad5c2d2e7f273e9d37508df5ce31e9f67dec3")
	if err != nil {
		t.Fatal(err)
	}
	got, err := model.sum(message, request)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:]) != string(want) {
		t.Fatalf("nested MD5/SHA-1 trailer = %x, want %x", got, want)
	}

	request[51] ^= 1
	changed, err := model.sum(message, request)
	if err != nil {
		t.Fatal(err)
	}
	if changed == got {
		t.Fatal("trailer did not bind a changed request core")
	}
}

func TestTrailerModelRejectsInvalidRequestGeometry(t *testing.T) {
	var model trailerModel
	var message trailerMD5Message
	if _, err := model.sum(message, make([]byte, minimumMode7RequestPrefixBytes-1)); err == nil {
		t.Fatal("short mode-7 request accepted")
	}
	if _, err := model.sum(message, make([]byte, maximumTransportEnvelopeBytes)); err == nil {
		t.Fatal("oversized mode-7 request accepted")
	}
}
