package fpsync

import (
	"context"
	"fmt"
	"io"

	ios "github.com/danielpaulus/go-ios/ios"
	"github.com/danielpaulus/go-ios/ios/afc"
)

const (
	requestPath           = "/AirFair/sync/afsync.rq"
	requestSignaturePath  = "/AirFair/sync/afsync.rq.sig"
	responsePath          = "/AirFair/sync/afsync.rs"
	responseSignaturePath = "/AirFair/sync/afsync.rs.sig"
)

// Options controls one explicit live device registration sync.
type Options struct {
	UDID                  string
	ArtifactDirectory     string
	InstallIPA            string
	AcknowledgeThirdParty bool
	Progress              io.Writer
}

// Result is the non-identifying public summary of a completed live sync.
type Result struct {
	Schema           string `json:"schema"`
	Success          bool   `json:"success"`
	InstalledIPA     bool   `json:"installed_ipa"`
	PrivateArtifacts bool   `json:"private_artifacts"`
	ValidationBasis  string `json:"validation_basis"`
}

func validAuthNumbers(value []byte) bool {
	if len(value) == 0 || value[0] == ',' || value[len(value)-1] == ',' {
		return false
	}
	previousComma := false
	for _, character := range value {
		if character == ',' {
			if previousComma {
				return false
			}
			previousComma = true
			continue
		}
		if character < '0' || character > '9' {
			return false
		}
		previousComma = false
	}
	return true
}

func exchangeAFC(ctx context.Context, device ios.DeviceEntry, udid string, readyGrappa []byte, step2 step2Response, server *threeUServer, artifacts artifactSink, progress io.Writer) (returnErr error) {
	client, err := afc.New(device)
	if err != nil {
		return fmt.Errorf("connect to AFC: %w", err)
	}
	defer func() {
		if err := client.Close(); returnErr == nil && err != nil {
			returnErr = err
		}
	}()
	request, err := readAFCFile(client, requestPath, maximumRequestBytes)
	if err != nil {
		return err
	}
	requestSignature, err := readAFCFile(client, requestSignaturePath, maximumSignatureBytes)
	if err != nil {
		return err
	}
	if len(requestSignature) != expectedSignatureBytes {
		return fmt.Errorf("afsync.rq.sig has %d bytes, want %d", len(requestSignature), expectedSignatureBytes)
	}
	if err := artifacts.save("afsync.rq", request); err != nil {
		return fmt.Errorf("save private afsync.rq: %w", err)
	}
	if err := artifacts.save("afsync.rq.sig", requestSignature); err != nil {
		return fmt.Errorf("save private afsync.rq.sig: %w", err)
	}
	values, err := readFairPlayDeviceValues(device)
	if err != nil {
		return err
	}
	step3Request, err := buildStep3Request(
		values.deviceType, values.keyTypeSupport, step2.value, udid,
		values.certificate, readyGrappa, request, requestSignature,
	)
	if err != nil {
		return fmt.Errorf("build 3u step 3: %w", err)
	}
	responseData, err := server.post(ctx, "step3", step3Request)
	if err != nil {
		return err
	}
	response, err := parseStep3Response(responseData)
	if err != nil {
		return err
	}
	if !validAuthNumbers(response.authNumbers) {
		return fmt.Errorf("step 3 auth number list is malformed")
	}
	for name, data := range map[string][]byte{
		"afsync.rs":        response.response,
		"afsync.rs.sig":    response.signature,
		"auth-numbers.txt": response.authNumbers,
	} {
		if err := artifacts.save(name, data); err != nil {
			return fmt.Errorf("save private %s: %w", name, err)
		}
	}
	if err := writeAndVerifyAFCFile(client, responsePath, response.response, maximumRequestBytes); err != nil {
		return err
	}
	if err := writeAndVerifyAFCFile(client, responseSignaturePath, response.signature, maximumSignatureBytes); err != nil {
		return err
	}
	reportProgress(progress, "3u sync: imported and verified AFC response files")
	return nil
}

// Run performs the mapped 3u legacy AirFair registration flow. It sends
// device-bound FairPlay data to a third party and therefore requires an explicit
// acknowledgement on every invocation.
func Run(ctx context.Context, options Options) (Result, error) {
	result := Result{
		Schema: "unfairplay-3ufpsync-v1", ValidationBasis: "live-device-atc-and-3u-server",
		PrivateArtifacts: options.ArtifactDirectory != "", InstalledIPA: options.InstallIPA != "",
	}
	if !options.AcknowledgeThirdParty {
		return result, fmt.Errorf("3u sync requires explicit third-party acknowledgement")
	}
	if err := validateInstallIPA(options.InstallIPA); err != nil {
		return result, err
	}
	artifacts, err := newArtifactSink(options.ArtifactDirectory)
	if err != nil {
		return result, err
	}
	server, err := newThreeUServer(artifacts)
	if err != nil {
		return result, err
	}
	device, udid, err := resolveDevice(options.UDID)
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	step2Request, err := buildStep2Request(udid)
	if err != nil {
		return result, err
	}
	step2Data, err := server.post(ctx, "step2", step2Request)
	if err != nil {
		return result, err
	}
	step2, err := parseStep2Response(step2Data)
	if err != nil {
		return result, err
	}
	reportProgress(options.Progress, "3u sync: accepted bounded step 2 response")

	transport, err := newLiveATCTransport(device)
	if err != nil {
		return result, err
	}
	open := true
	defer func() {
		if open {
			_ = transport.close()
		}
	}()
	readyGrappa, err := requestATCSync(transport, step2.grappa, artifacts, options.Progress)
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := exchangeAFC(ctx, device, udid, readyGrappa, step2, server, artifacts, options.Progress); err != nil {
		return result, err
	}
	if err := finishATCSync(transport, artifacts, options.Progress); err != nil {
		return result, err
	}
	if err := transport.close(); err != nil {
		return result, fmt.Errorf("close ATC: %w", err)
	}
	open = false
	if options.InstallIPA != "" {
		if err := installIPA(device, options.InstallIPA); err != nil {
			return result, err
		}
		reportProgress(options.Progress, "3u sync: installed explicitly supplied IPA")
	}
	result.Success = true
	return result, nil
}
