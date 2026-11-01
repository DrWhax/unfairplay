package airfair

import (
	"crypto/aes"
	"encoding/binary"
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

func TestBuildIOS16CoreWorkspaceSyntheticControl(t *testing.T) {
	payload := make([]byte, 37)
	for index := range payload {
		payload[index] = byte(23*index + 5)
	}
	var tag state16Block
	for index := range tag {
		tag[index] = byte(31*index + 7)
	}
	workspace, err := buildIOS16CoreWorkspace(110103, payload, tag)
	if err != nil {
		t.Fatal(err)
	}
	if len(workspace)%aes.BlockSize != 0 {
		t.Fatalf("core workspace has %d bytes", len(workspace))
	}
	if got := binary.BigEndian.Uint32(workspace[4:8]) ^ 0x878e27a1; got != 110103 {
		t.Fatalf("core selector = %d", got)
	}
	if got := binary.BigEndian.Uint32(workspace[16:20]); got != 7 {
		t.Fatalf("core mode = %d", got)
	}
	if got := binary.BigEndian.Uint32(workspace[20:24]); got != uint32(len(payload)) {
		t.Fatalf("core payload length = %d", got)
	}
	if string(workspace[24:24+len(payload)]) != string(payload) {
		t.Fatal("core workspace did not preserve payload")
	}
	cursor := 24 + len(payload)
	if string(workspace[cursor:cursor+len(tag)]) != string(tag[:]) {
		t.Fatal("core workspace did not preserve tag")
	}
	cursor += len(tag)
	if string(workspace[cursor:cursor+len(ios16CoreFixedTail)]) != string(ios16CoreFixedTail[:]) {
		t.Fatal("core workspace has the wrong fixed tail")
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
