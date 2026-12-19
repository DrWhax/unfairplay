package fpsync

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestCRC16XMODEMVector(t *testing.T) {
	if got := crc16XMODEM([]byte("123456789")); got != 0x31c3 {
		t.Fatalf("CRC-16/XMODEM = %#x", got)
	}
}

func TestPackRoundTrip(t *testing.T) {
	encoded, err := makePack([]byte("synthetic"), 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := parsePack(encoded)
	if err != nil || decoded.kind != 0x1234 || string(decoded.region) != "synthetic" {
		t.Fatalf("decoded pack = %#x %q, %v", decoded.kind, decoded.region, err)
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"short":     func(data []byte) []byte { return data[:11] },
		"magic":     func(data []byte) []byte { data[0] ^= 1; return data },
		"crc":       func(data []byte) []byte { data[6] ^= 1; return data },
		"truncated": func(data []byte) []byte { return data[:len(data)-1] },
		"trailing":  func(data []byte) []byte { return append(data, 0) },
		"oversized": func(data []byte) []byte {
			binary.LittleEndian.PutUint32(data[8:12], maximumPackRegionBytes+1)
			return data[:12]
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := mutate(append([]byte(nil), encoded...))
			if _, err := parsePack(candidate); err == nil {
				t.Fatal("malformed PackType was accepted")
			}
		})
	}
}

func TestUDIDNormalizationIsExact(t *testing.T) {
	for input, expected := range map[string]string{
		"00112233AABBCCDDEEFF0011":  "00112233-aabbccddeeff0011",
		"00112233-AABBCCDDEEFF0011": "00112233-aabbccddeeff0011",
	} {
		got, err := normalizeUDID(input)
		if err != nil || got != expected {
			t.Fatalf("normalize %q = %q, %v", input, got, err)
		}
	}
	for _, input := range []string{"", "0011", "00112233-aabb", "0011223z-aabbccddeeff0011"} {
		if _, err := normalizeUDID(input); err == nil {
			t.Fatalf("invalid UDID %q was accepted", input)
		}
	}
}

func TestStep2CodecIsBoundedAndExact(t *testing.T) {
	requestData, err := buildStep2Request("00112233-aabbccddeeff0011")
	if err != nil {
		t.Fatal(err)
	}
	request, err := parsePack(requestData)
	if err != nil || request.kind != step2RequestKind || binary.LittleEndian.Uint32(request.region[:4]) != 24 || string(request.region[4:]) != "00112233aabbccddeeff0011" {
		t.Fatalf("step 2 request = %#x %x, %v", request.kind, request.region, err)
	}

	grappa := make([]byte, expectedStep2GrappaBytes)
	region := binary.LittleEndian.AppendUint32(nil, 0x11223344)
	region = binary.LittleEndian.AppendUint32(region, uint32(len(grappa)))
	region = append(region, grappa...)
	responseData, err := makePack(region, step2ResponseKind)
	if err != nil {
		t.Fatal(err)
	}
	response, err := parseStep2Response(responseData)
	if err != nil || response.value != 0x11223344 || len(response.grappa) != expectedStep2GrappaBytes {
		t.Fatalf("step 2 response = %+v, %v", response, err)
	}
	region = append(region, 0)
	trailing, _ := makePack(region, step2ResponseKind)
	if _, err := parseStep2Response(trailing); err == nil {
		t.Fatal("step 2 trailing data was accepted")
	}
	shortGrappa := binary.LittleEndian.AppendUint32(nil, 0x11223344)
	shortGrappa = binary.LittleEndian.AppendUint32(shortGrappa, 1)
	shortGrappa = append(shortGrappa, 0)
	wrongSize, _ := makePack(shortGrappa, step2ResponseKind)
	if _, err := parseStep2Response(wrongSize); err == nil {
		t.Fatal("step 2 Grappa with unknown size was accepted")
	}
}

func TestStep3CodecIsBoundedAndExact(t *testing.T) {
	signature := []byte(strings.Repeat("s", expectedSignatureBytes))
	requestData, err := buildStep3Request(1, 2, 3, "00112233-aabbccddeeff0011", []byte("certificate"), []byte("ready"), []byte("request"), signature)
	if err != nil {
		t.Fatal(err)
	}
	request, err := parsePack(requestData)
	if err != nil || request.kind != step3RequestKind {
		t.Fatalf("step 3 request kind = %#x, %v", request.kind, err)
	}
	for offset, expected := range map[int]uint32{0: 1, 4: 2, 8: 3, 12: 12} {
		if got := binary.LittleEndian.Uint32(request.region[offset : offset+4]); got != expected {
			t.Fatalf("step 3 word at %d = %d", offset, got)
		}
	}
	if _, err := buildStep3Request(1, 2, 3, "00112233-aabbccddeeff0011", []byte("certificate"), []byte("ready"), []byte("request"), []byte("bad")); err == nil {
		t.Fatal("wrong request signature length was accepted")
	}

	region := []byte{}
	for _, field := range [][]byte{[]byte("response"), signature, []byte("1,2,3")} {
		region = binary.LittleEndian.AppendUint32(region, uint32(len(field)))
		region = append(region, field...)
	}
	responseData, _ := makePack(region, step3ResponseKind)
	response, err := parseStep3Response(responseData)
	if err != nil || string(response.response) != "response" || string(response.signature) != string(signature) || string(response.authNumbers) != "1,2,3" {
		t.Fatalf("step 3 response = %+v, %v", response, err)
	}
	trailing, _ := makePack(append(region, 0), step3ResponseKind)
	if _, err := parseStep3Response(trailing); err == nil {
		t.Fatal("step 3 trailing data was accepted")
	}
	wrongSignatureRegion := []byte{}
	for _, field := range [][]byte{[]byte("response"), []byte("bad"), []byte("1,2,3")} {
		wrongSignatureRegion = binary.LittleEndian.AppendUint32(wrongSignatureRegion, uint32(len(field)))
		wrongSignatureRegion = append(wrongSignatureRegion, field...)
	}
	wrongSignature, _ := makePack(wrongSignatureRegion, step3ResponseKind)
	if _, err := parseStep3Response(wrongSignature); err == nil {
		t.Fatal("step 3 response with unknown signature size was accepted")
	}
}

func TestStep3MappedErrorsReject(t *testing.T) {
	message := []byte("synthetic failure")
	region := binary.LittleEndian.AppendUint32(nil, uint32(len(message)))
	region = append(region, message...)
	encoded, _ := makePack(region, messageResponseKind)
	if _, err := parseStep3Response(encoded); err == nil || !strings.Contains(err.Error(), "synthetic failure") {
		t.Fatalf("mapped error = %v", err)
	}
	encoded, _ = makePack([]byte("error"), 0x12c9)
	if _, err := parseStep3Response(encoded); err == nil {
		t.Fatal("coded error was accepted")
	}
}
