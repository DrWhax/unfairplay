package fpsync

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	ios "github.com/danielpaulus/go-ios/ios"
	"github.com/danielpaulus/go-ios/ios/afc"
	"github.com/danielpaulus/go-ios/ios/zipconduit"
)

const fairPlayLockdownDomain = "com.apple.mobile.iTunes"

type fairPlayDeviceValues struct {
	deviceType     uint32
	keyTypeSupport uint32
	certificate    []byte
}

func resolveDevice(target string) (ios.DeviceEntry, string, error) {
	devices, err := ios.ListDevices()
	if err != nil {
		return ios.DeviceEntry{}, "", fmt.Errorf("list iOS devices: %w", err)
	}
	if target != "" {
		normalized, err := normalizeUDID(target)
		if err != nil {
			return ios.DeviceEntry{}, "", err
		}
		for _, device := range devices.DeviceList {
			serial, normalizeErr := normalizeUDID(device.Properties.SerialNumber)
			if normalizeErr == nil && serial == normalized {
				return device, normalized, nil
			}
		}
		return ios.DeviceEntry{}, "", fmt.Errorf("requested iOS device is not connected")
	}
	var selected []ios.DeviceEntry
	for _, device := range devices.DeviceList {
		if strings.EqualFold(device.Properties.ConnectionType, "USB") {
			selected = append(selected, device)
		}
	}
	if len(selected) == 0 {
		return ios.DeviceEntry{}, "", fmt.Errorf("no USB-connected iOS device found; pass --udid to target a network device")
	}
	if len(selected) != 1 {
		return ios.DeviceEntry{}, "", fmt.Errorf("found %d USB-connected iOS devices; pass --udid", len(selected))
	}
	normalized, err := normalizeUDID(selected[0].Properties.SerialNumber)
	if err != nil {
		return ios.DeviceEntry{}, "", fmt.Errorf("connected device uses an unsupported UDID form: %w", err)
	}
	return selected[0], normalized, nil
}

func uint32Value(value any, name string) (uint32, error) {
	number, ok := plistUnsigned(value)
	if !ok || number > uint64(^uint32(0)) {
		return 0, fmt.Errorf("%s is not uint32", name)
	}
	return uint32(number), nil
}

func readFairPlayDeviceValues(device ios.DeviceEntry) (fairPlayDeviceValues, error) {
	connection, err := ios.ConnectLockdownWithSession(device)
	if err != nil {
		return fairPlayDeviceValues{}, fmt.Errorf("connect to lockdownd: %w", err)
	}
	defer connection.Close()
	domainValue, err := connection.GetValueForDomain("", fairPlayLockdownDomain)
	if err != nil {
		return fairPlayDeviceValues{}, fmt.Errorf("read FairPlay domain: %w", err)
	}
	domain, ok := domainValue.(map[string]any)
	if !ok {
		return fairPlayDeviceValues{}, fmt.Errorf("FairPlay domain is not a dictionary")
	}
	deviceType, err := uint32Value(domain["FairPlayDeviceType"], "FairPlayDeviceType")
	if err != nil {
		return fairPlayDeviceValues{}, err
	}
	keyTypeSupport, err := uint32Value(domain["KeyTypeSupportVersion"], "KeyTypeSupportVersion")
	if err != nil {
		return fairPlayDeviceValues{}, err
	}
	certificate, ok := domain["FairPlayCertificate"].([]byte)
	if !ok || len(certificate) == 0 || len(certificate) > maximumCertificateBytes {
		return fairPlayDeviceValues{}, fmt.Errorf("FairPlayCertificate has no bounded byte value")
	}
	return fairPlayDeviceValues{
		deviceType:     deviceType,
		keyTypeSupport: keyTypeSupport,
		certificate:    append([]byte(nil), certificate...),
	}, nil
}

func readAFCFile(client *afc.Client, path string, maximum int) ([]byte, error) {
	info, err := client.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat AFC %s: %w", path, err)
	}
	if info.Size <= 0 || info.Size > int64(maximum) {
		return nil, fmt.Errorf("AFC %s has invalid length %d", path, info.Size)
	}
	file, err := client.Open(path, afc.READ_ONLY)
	if err != nil {
		return nil, fmt.Errorf("open AFC %s: %w", path, err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil {
		return nil, fmt.Errorf("read AFC %s: %w", path, err)
	}
	if len(data) > maximum || int64(len(data)) != info.Size {
		return nil, fmt.Errorf("AFC %s read %d bytes, stat reported %d", path, len(data), info.Size)
	}
	return data, nil
}

func writeAndVerifyAFCFile(client *afc.Client, path string, data []byte, maximum int) error {
	if err := client.WriteToFile(bytes.NewReader(data), path); err != nil {
		return fmt.Errorf("write AFC %s: %w", path, err)
	}
	written, err := readAFCFile(client, path, maximum)
	if err != nil {
		return err
	}
	if !bytes.Equal(written, data) {
		return fmt.Errorf("AFC %s verification mismatch", path)
	}
	return nil
}

func validateInstallIPA(path string) error {
	if path == "" {
		return nil
	}
	if !strings.EqualFold(filepath.Ext(path), ".ipa") {
		return fmt.Errorf("--install-ipa must name an IPA")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect install IPA: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("install IPA must be a nonempty regular file")
	}
	return nil
}

func installIPA(device ios.DeviceEntry, path string) error {
	connection, err := zipconduit.New(device)
	if err != nil {
		return fmt.Errorf("connect to streaming zip conduit: %w", err)
	}
	defer connection.Close()
	if err := connection.SendFile(path); err != nil {
		return fmt.Errorf("install explicitly supplied IPA: %w", err)
	}
	return nil
}
