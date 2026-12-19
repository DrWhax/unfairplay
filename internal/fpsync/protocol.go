// Package fpsync implements the opt-in 3uTools legacy AirFair sync flow.
//
// The PackType codec and field layout are adapted from 3uFPSync commit
// 56eec831dee2244efa3ddabb76d2bb85904e2859 under its MIT license. See
// LICENSE-3UFPSYNC.txt at the repository root.
package fpsync

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	packMagic                 = uint32(0x35467891)
	maximumPackRegionBytes    = 1 << 20
	maximumCertificateBytes   = 64 << 10
	maximumGrappaBytes        = 64 << 10
	maximumRequestBytes       = 1 << 20
	maximumSignatureBytes     = 64 << 10
	maximumAuthNumbersBytes   = 4 << 10
	maximumServerMessageBytes = 4 << 10
	expectedSignatureBytes    = 21
	expectedStep2GrappaBytes  = 84
	step2RequestKind          = uint16(0x64d2)
	step2ResponseKind         = uint16(0x64cb)
	step3RequestKind          = uint16(0x64cc)
	step3ResponseKind         = uint16(0x64cd)
	messageResponseKind       = uint16(0x64cf)
)

type pack struct {
	kind   uint16
	region []byte
}

type step2Response struct {
	value  uint32
	grappa []byte
}

type step3Response struct {
	response    []byte
	signature   []byte
	authNumbers []byte
}

type serverResponseError struct {
	stage   string
	code    uint8
	message string
}

func (e serverResponseError) Error() string {
	if e.message != "" {
		return fmt.Sprintf("3u %s rejected the request: %q", e.stage, e.message)
	}
	return fmt.Sprintf("3u %s rejected the request with code %#x", e.stage, e.code)
}

func crc16XMODEM(data []byte) uint16 {
	var crc uint16
	for _, value := range data {
		crc ^= uint16(value) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func makePack(region []byte, kind uint16) ([]byte, error) {
	if len(region) > maximumPackRegionBytes {
		return nil, fmt.Errorf("PackType region has %d bytes, maximum is %d", len(region), maximumPackRegionBytes)
	}
	encoded := make([]byte, 12+len(region))
	binary.LittleEndian.PutUint32(encoded[0:4], packMagic)
	binary.LittleEndian.PutUint16(encoded[4:6], kind)
	binary.LittleEndian.PutUint16(encoded[6:8], crc16XMODEM(region))
	binary.LittleEndian.PutUint32(encoded[8:12], uint32(len(region)))
	copy(encoded[12:], region)
	return encoded, nil
}

func parsePack(data []byte) (pack, error) {
	if len(data) < 12 {
		return pack{}, fmt.Errorf("PackType has %d bytes, want at least 12", len(data))
	}
	if magic := binary.LittleEndian.Uint32(data[0:4]); magic != packMagic {
		return pack{}, fmt.Errorf("PackType magic is %#x, want %#x", magic, packMagic)
	}
	regionLength := binary.LittleEndian.Uint32(data[8:12])
	if regionLength > maximumPackRegionBytes {
		return pack{}, fmt.Errorf("PackType region length %d exceeds %d", regionLength, maximumPackRegionBytes)
	}
	expectedLength := 12 + int(regionLength)
	if len(data) != expectedLength {
		return pack{}, fmt.Errorf("PackType length is %d, header declares %d", len(data), expectedLength)
	}
	region := data[12:]
	expectedCRC := binary.LittleEndian.Uint16(data[6:8])
	if actual := crc16XMODEM(region); actual != expectedCRC {
		return pack{}, fmt.Errorf("PackType CRC is %#04x, calculated %#04x", expectedCRC, actual)
	}
	return pack{kind: binary.LittleEndian.Uint16(data[4:6]), region: region}, nil
}

func normalizeUDID(value string) (string, error) {
	candidate := strings.TrimSpace(value)
	if len(candidate) == 24 {
		candidate = candidate[:8] + "-" + candidate[8:]
	}
	if len(candidate) != 25 || candidate[8] != '-' {
		return "", fmt.Errorf("device UDID must be 24 hexadecimal digits, optionally dashed after digit 8")
	}
	hexValue := candidate[:8] + candidate[9:]
	if _, err := hex.DecodeString(hexValue); err != nil {
		return "", fmt.Errorf("device UDID must be 24 hexadecimal digits, optionally dashed after digit 8")
	}
	return strings.ToLower(candidate), nil
}

func udidBytes(value string) ([]byte, error) {
	normalized, err := normalizeUDID(value)
	if err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(normalized[:8] + normalized[9:])
	if err != nil {
		return nil, fmt.Errorf("decode normalized device UDID: %w", err)
	}
	return decoded, nil
}

func buildStep2Request(udid string) ([]byte, error) {
	decoded, err := udidBytes(udid)
	if err != nil {
		return nil, err
	}
	hexUDID := []byte(hex.EncodeToString(decoded))
	region := make([]byte, 4+len(hexUDID))
	binary.LittleEndian.PutUint32(region[:4], uint32(len(hexUDID)))
	copy(region[4:], hexUDID)
	return makePack(region, step2RequestKind)
}

func readSized(region []byte, position *int, name string, maximum int) ([]byte, error) {
	if len(region)-*position < 4 {
		return nil, fmt.Errorf("%s length is truncated", name)
	}
	length := binary.LittleEndian.Uint32(region[*position : *position+4])
	*position += 4
	if length == 0 {
		return nil, fmt.Errorf("%s is empty", name)
	}
	if length > uint32(maximum) {
		return nil, fmt.Errorf("%s length %d exceeds %d", name, length, maximum)
	}
	end := *position + int(length)
	if end > len(region) {
		return nil, fmt.Errorf("%s has %d bytes, header declares %d", name, len(region)-*position, length)
	}
	value := region[*position:end]
	*position = end
	return value, nil
}

func parseStep2Response(data []byte) (step2Response, error) {
	decoded, err := parsePack(data)
	if err != nil {
		return step2Response{}, err
	}
	if uint8(decoded.kind) == 0xc9 {
		return step2Response{}, serverResponseError{stage: "step 2", code: uint8(decoded.kind >> 8)}
	}
	if decoded.kind != step2ResponseKind {
		return step2Response{}, fmt.Errorf("step 2 response kind is %#x, want %#x", decoded.kind, step2ResponseKind)
	}
	if len(decoded.region) < 8 {
		return step2Response{}, fmt.Errorf("step 2 response header is truncated")
	}
	position := 4
	grappa, err := readSized(decoded.region, &position, "step 2 Grappa", maximumGrappaBytes)
	if err != nil {
		return step2Response{}, err
	}
	if len(grappa) != expectedStep2GrappaBytes {
		return step2Response{}, fmt.Errorf("step 2 Grappa has %d bytes, want %d", len(grappa), expectedStep2GrappaBytes)
	}
	if position != len(decoded.region) {
		return step2Response{}, fmt.Errorf("step 2 response has %d trailing bytes", len(decoded.region)-position)
	}
	return step2Response{value: binary.LittleEndian.Uint32(decoded.region[:4]), grappa: append([]byte(nil), grappa...)}, nil
}

func appendSized(region []byte, name string, value []byte, maximum int) ([]byte, error) {
	if len(value) == 0 {
		return nil, fmt.Errorf("%s is empty", name)
	}
	if len(value) > maximum {
		return nil, fmt.Errorf("%s has %d bytes, maximum is %d", name, len(value), maximum)
	}
	region = binary.LittleEndian.AppendUint32(region, uint32(len(value)))
	return append(region, value...), nil
}

func buildStep3Request(deviceType, keyTypeSupport, step2Value uint32, udid string, certificate, readyGrappa, request, requestSignature []byte) ([]byte, error) {
	if len(requestSignature) != expectedSignatureBytes {
		return nil, fmt.Errorf("afsync.rq.sig has %d bytes, want %d", len(requestSignature), expectedSignatureBytes)
	}
	decodedUDID, err := udidBytes(udid)
	if err != nil {
		return nil, err
	}
	region := make([]byte, 0, 16+len(decodedUDID)+len(certificate)+len(readyGrappa)+len(request)+len(requestSignature)+16)
	region = binary.LittleEndian.AppendUint32(region, deviceType)
	region = binary.LittleEndian.AppendUint32(region, keyTypeSupport)
	region = binary.LittleEndian.AppendUint32(region, step2Value)
	region = binary.LittleEndian.AppendUint32(region, uint32(len(decodedUDID)))
	region = append(region, decodedUDID...)
	for _, field := range []struct {
		name    string
		value   []byte
		maximum int
	}{
		{"FairPlay certificate", certificate, maximumCertificateBytes},
		{"ReadyForSync Grappa", readyGrappa, maximumGrappaBytes},
		{"afsync.rq", request, maximumRequestBytes},
		{"afsync.rq.sig", requestSignature, maximumSignatureBytes},
	} {
		region, err = appendSized(region, field.name, field.value, field.maximum)
		if err != nil {
			return nil, err
		}
	}
	return makePack(region, step3RequestKind)
}

func parseStep3Response(data []byte) (step3Response, error) {
	decoded, err := parsePack(data)
	if err != nil {
		return step3Response{}, err
	}
	if uint8(decoded.kind) == 0xc9 {
		return step3Response{}, serverResponseError{stage: "step 3", code: uint8(decoded.kind >> 8)}
	}
	position := 0
	if decoded.kind == messageResponseKind {
		message, readErr := readSized(decoded.region, &position, "step 3 error message", maximumServerMessageBytes)
		if readErr != nil {
			return step3Response{}, readErr
		}
		if position != len(decoded.region) {
			return step3Response{}, fmt.Errorf("step 3 error response has %d trailing bytes", len(decoded.region)-position)
		}
		return step3Response{}, serverResponseError{stage: "step 3", message: string(message)}
	}
	if decoded.kind != step3ResponseKind {
		return step3Response{}, fmt.Errorf("step 3 response kind is %#x, want %#x", decoded.kind, step3ResponseKind)
	}
	response, err := readSized(decoded.region, &position, "afsync.rs", maximumRequestBytes)
	if err != nil {
		return step3Response{}, err
	}
	signature, err := readSized(decoded.region, &position, "afsync.rs.sig", maximumSignatureBytes)
	if err != nil {
		return step3Response{}, err
	}
	if len(signature) != expectedSignatureBytes {
		return step3Response{}, fmt.Errorf("afsync.rs.sig has %d bytes, want %d", len(signature), expectedSignatureBytes)
	}
	authNumbers, err := readSized(decoded.region, &position, "auth number list", maximumAuthNumbersBytes)
	if err != nil {
		return step3Response{}, err
	}
	if position != len(decoded.region) {
		return step3Response{}, fmt.Errorf("step 3 response has %d trailing bytes", len(decoded.region)-position)
	}
	return step3Response{
		response:    append([]byte(nil), response...),
		signature:   append([]byte(nil), signature...),
		authNumbers: append([]byte(nil), authNumbers...),
	}, nil
}
