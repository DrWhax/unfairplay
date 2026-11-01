package airfair

import (
	"encoding/hex"
	"testing"
)

func TestDeriveCoreKeySyntheticControl(t *testing.T) {
	var message trailerMD5Message
	for index := range message {
		message[index] = byte(13*index + 7)
	}
	want, err := hex.DecodeString("1d63dea5a79500663b624c2f8890836d")
	if err != nil {
		t.Fatal(err)
	}
	got := deriveCoreKey(message)
	if string(got[:]) != string(want) {
		t.Fatalf("core key = %x, want %x", got, want)
	}
}

func TestEncryptCoreCBCReturnsRequestedPrefix(t *testing.T) {
	var message trailerMD5Message
	for index := range message {
		message[index] = byte(13*index + 7)
	}
	var iv coreIV
	for index := range iv {
		iv[index] = byte(23*index + 9)
	}
	plaintext := make([]byte, 48)
	for index := range plaintext {
		plaintext[index] = byte(31*index + 5)
	}
	want, err := hex.DecodeString("ba26518b0684772e31a16eef076095abe41d10e6f72d20ddba27463e498cf25b20f54a")
	if err != nil {
		t.Fatal(err)
	}
	got, err := encryptCoreCBC(plaintext, len(want), deriveCoreKey(message), iv)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("core ciphertext = %x, want %x", got, want)
	}
	got[0] ^= 0xff
	if plaintext[0] == got[0] {
		t.Fatal("core ciphertext aliases plaintext")
	}
}

func TestEncryptCoreCBCRejectsInvalidGeometry(t *testing.T) {
	if _, err := encryptCoreCBC(make([]byte, 15), 15, coreKey{}, coreIV{}); err == nil {
		t.Fatal("unaligned core plaintext accepted")
	}
	if _, err := encryptCoreCBC(make([]byte, 16), 17, coreKey{}, coreIV{}); err == nil {
		t.Fatal("oversized core output accepted")
	}
}
