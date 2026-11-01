package airfair

import "testing"

func syntheticIOS16PayloadMaterial(variableBytes int) ios16PayloadMaterial {
	material := ios16PayloadMaterial{
		lead:          0x23,
		variableState: make([]byte, variableBytes),
	}
	for index := range material.nonce0 {
		material.nonce0[index] = byte(7*index + 3)
	}
	for index := range material.head {
		material.head[index] = byte(11*index + 5)
		material.nonce1[index] = byte(13*index + 7)
		material.nonce2[index] = byte(17*index + 9)
	}
	for index := range material.variableState {
		material.variableState[index] = byte(19*index + 11)
	}
	for index := range material.state {
		material.state[index] = byte(23*index + 13)
	}
	for word := range material.tailWords {
		for index := range material.tailWords[word] {
			material.tailWords[word][index] = byte(29*word + 31*index + 17)
		}
	}
	return material
}

func TestBuildIOS16PayloadSyntheticControl(t *testing.T) {
	material := syntheticIOS16PayloadMaterial(16)
	payload, err := buildIOS16Payload(material)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != ios16PayloadFixedBytes+len(material.variableState) {
		t.Fatalf("AirFair payload has %d bytes", len(payload))
	}
	if payload[0] != 1 || payload[1] != material.lead {
		t.Fatalf("AirFair payload header = %x", payload[:2])
	}
	cursor := 2
	for _, field := range [][]byte{
		material.nonce0[:], material.head[:], material.nonce1[:], material.variableState,
		ios16PayloadDelimiter[:], material.nonce2[:], material.state[:],
	} {
		if string(payload[cursor:cursor+len(field)]) != string(field) {
			t.Fatalf("AirFair payload field at %d does not match", cursor)
		}
		cursor += len(field)
	}
	for index, word := range material.tailWords {
		fixedBytes := ios16PayloadTailFixedBytes[index]
		if string(payload[cursor:cursor+fixedBytes]) != string(ios16PayloadTailFixed[index][:fixedBytes]) {
			t.Fatalf("AirFair payload fixed tail %d does not match", index)
		}
		cursor += fixedBytes
		if string(payload[cursor:cursor+len(word)]) != string(word[:]) {
			t.Fatalf("AirFair payload word %d does not match", index)
		}
		cursor += len(word)
	}
	last := len(ios16PayloadTailFixed) - 1
	fixedBytes := ios16PayloadTailFixedBytes[last]
	if string(payload[cursor:]) != string(ios16PayloadTailFixed[last][:fixedBytes]) {
		t.Fatal("AirFair payload final tail does not match")
	}
}

func TestBuildIOS16PayloadRejectsOversizedVariableState(t *testing.T) {
	material := ios16PayloadMaterial{variableState: make([]byte, maximumTransportEnvelopeBytes-ios16PayloadFixedBytes+1)}
	if _, err := buildIOS16Payload(material); err == nil {
		t.Fatal("oversized AirFair variable state accepted")
	}
}
