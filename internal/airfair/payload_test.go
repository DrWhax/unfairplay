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

func TestDeriveIOS16PayloadMaterialSyntheticControl(t *testing.T) {
	var entropy ios16RetainedEntropy
	for index := range entropy.primary {
		entropy.primary[index] = byte(17*index + 3)
	}
	for index := range entropy.overwrite {
		entropy.overwrite[index] = byte(19*index + 5)
	}
	var remainder ios16PayloadRemainder
	remainder.lead = 0x23
	for index := range remainder.nonce0 {
		remainder.nonce0[index] = byte(23*index + 7)
	}
	for index := range remainder.nonce1 {
		remainder.nonce1[index] = byte(29*index + 11)
		remainder.nonce2[index] = byte(31*index + 13)
		remainder.stateHead[index] = byte(37*index + 17)
	}
	for word := range remainder.tailWords {
		for index := range remainder.tailWords[word] {
			remainder.tailWords[word][index] = byte(41*word + 43*index + 19)
		}
	}
	material, tag, err := deriveIOS16PayloadMaterial(entropy, 16, remainder)
	if err != nil {
		t.Fatal(err)
	}
	if string(material.head[:]) != string(entropy.primary[62:66]) {
		t.Fatal("AirFair payload head did not come from primary entropy")
	}
	if string(material.variableState) != string(entropy.overwrite[6:22]) {
		t.Fatal("AirFair payload variable state did not come from overwrite entropy")
	}
	stateTailOffset := 144 + int(entropy.primary[144])%96
	if string(material.state[4:]) != string(entropy.primary[stateTailOffset:stateTailOffset+48]) {
		t.Fatal("AirFair payload state tail did not come from primary entropy")
	}
	tagOffset := int(entropy.primary[0]) % 111
	if string(tag[:]) != string(entropy.primary[tagOffset:tagOffset+len(tag)]) {
		t.Fatal("AirFair payload tag did not come from primary entropy")
	}
	material.variableState[0] ^= 0xff
	if material.variableState[0] == entropy.overwrite[6] {
		t.Fatal("AirFair payload variable state aliases retained entropy")
	}
}

func TestDeriveIOS16PayloadMaterialRejectsInvalidLength(t *testing.T) {
	if _, _, err := deriveIOS16PayloadMaterial(ios16RetainedEntropy{}, 39, ios16PayloadRemainder{}); err == nil {
		t.Fatal("oversized retained variable state accepted")
	}
}
