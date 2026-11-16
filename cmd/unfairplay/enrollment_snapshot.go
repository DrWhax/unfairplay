package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/DrWhax/unfairplay/internal/fairplay"
	"github.com/DrWhax/unfairplay/internal/recovery"
	"github.com/spf13/cobra"
)

func newExportEnrollmentCommand() *cobra.Command {
	var options fairplay.EnrollmentExportOptions
	var output string
	command := &cobra.Command{
		Use: "export-enrollment", Short: "Export private Mac enrollment state without selecting an app", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output == "" {
				return fmt.Errorf("--output must be nonempty")
			}
			parent, err := os.Stat(filepath.Dir(output))
			if err != nil {
				return err
			}
			if !parent.IsDir() {
				return fmt.Errorf("snapshot output parent must be an existing directory")
			}
			if _, err := os.Lstat(output); err == nil {
				return fmt.Errorf("snapshot output already exists")
			} else if !os.IsNotExist(err) {
				return err
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			snapshot, err := fairplay.CollectEnrollmentSnapshot(options)
			if err != nil {
				return err
			}
			defer snapshot.Clear()
			if err := recovery.ValidateEnrollmentSnapshot(cmd.Context(), snapshot); err != nil {
				return fmt.Errorf("validate enrollment state: %w", err)
			}
			data, err := snapshot.MarshalBinary()
			if err != nil {
				return err
			}
			defer clear(data)
			if err := writePrivateFile(output, data); err != nil {
				return err
			}
			if err := restoreInvokingUserOwnership(output); err != nil {
				return err
			}
			return printJSON(map[string]any{"schema": "unfairplay-enrollment-export-v1", "success": true, "snapshot": output,
				"build": snapshot.BuildVersion, "container_authenticated": true, "model_validated": false,
				"warning": "This private snapshot contains enrollment state. Keep it secret; setup still requires a matching personalized IPA."})
		},
	}
	f := command.Flags()
	f.StringVar(&output, "output", "", "New private snapshot file in an existing directory (never overwritten)")
	f.StringVar(&options.SystemStatePath, "system-state", "", "System SC Info directory")
	f.StringVar(&options.SharedStatePath, "shared-state", "", "Shared SC Info directory")
	f.StringVar(&options.MACAddressPath, "iomac-file", "", "Private six-byte IOMACAddress file for archived state")
	f.StringVar(&options.HardwareInterface, "interface", "en0", "Built-in IORegistry network interface")
	f.StringVar(&options.ProductVersion, "product-version", "", "Archived source macOS product version")
	f.StringVar(&options.BuildVersion, "build-version", "", "Archived source macOS build version")
	_ = command.MarkFlagRequired("output")
	return command
}

// Both setup paths share the same model promotion gate. Failed candidates are
// removed even when diagnostic work is retained.
func validateRecoveredEnrollment(ctx context.Context, model []byte, ipa, output, profile string) (string, fairplay.DecryptResult, error) {
	var result fairplay.DecryptResult
	if err := ctx.Err(); err != nil {
		return "", result, err
	}
	candidate := filepath.Join(output, "fairplay-enrollment.candidate.bin")
	if err := writePrivateFile(candidate, model); err != nil {
		return "", result, err
	}
	defer os.Remove(candidate)
	fmt.Fprintf(os.Stderr, "recovery build=%s profile=%s phase=validate-ipa\n", executableVersion(), profile)
	result, err := fairplay.DecryptIPA(fairplay.DecryptOptions{
		InputPath: ipa, OutputPath: filepath.Join(output, "App.decrypted.ipa"),
		ReportPath: filepath.Join(output, "App.decrypted.json"), ModelPath: candidate,
	})
	if err != nil {
		return "", result, fmt.Errorf("validate recovered enrollment: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", result, err
	}
	enrollment := filepath.Join(output, "fairplay-enrollment.bin")
	if err := os.Link(candidate, enrollment); err != nil {
		return "", result, err
	}
	return enrollment, result, nil
}

func recoverSnapshotEnrollment(ctx context.Context, snapshotPath, ipaPath, work string) (enrollmentRecoveryOutcome, string, error) {
	var outcome enrollmentRecoveryOutcome
	snapshot, err := fairplay.ReadEnrollmentSnapshot(snapshotPath)
	if err != nil {
		return outcome, "", err
	}
	defer snapshot.Clear()
	// Freeze the IPA so license selection and final validation use the same
	// bytes, even if the caller replaces the original file during recovery.
	ipa := filepath.Join(work, "input.ipa")
	if err := copySetupIPA(ipaPath, ipa); err != nil {
		return outcome, "", err
	}
	licenses, err := fairplay.ReadIPAEnrollmentInputs(ipa)
	if err != nil {
		return outcome, "", err
	}
	defer licenses.Clear()
	const profile = "snapshot-ipa-sinf"
	recovered, err := recovery.RecoverEnrollmentSnapshot(ctx, snapshot, licenses, recoveryProgressReporter(profile))
	if err != nil {
		return outcome, "", fmt.Errorf("derive enrollment from snapshot: %w", err)
	}
	defer clear(recovered.EnrollmentModel)
	selector := licenses.Selector.Identifier()
	if recovered.Layout.SINFSelector != selector {
		return outcome, "", fmt.Errorf("recovered selector differs from IPA")
	}
	directory := filepath.Join(work, "recovery")
	if err := os.Mkdir(directory, 0700); err != nil {
		return outcome, "", err
	}
	model, result, err := validateRecoveredEnrollment(ctx, recovered.EnrollmentModel, ipa, directory, profile)
	if err != nil {
		return outcome, "", err
	}
	summary := map[string]any{
		"schema": "unfairplay-snapshot-recovery-v1", "success": true, "selector": selector,
		"enrollment_model": model, "decrypted_ipa": result.OutputPath, "decrypted_ipa_sha256": result.OutputSHA256,
		"encrypted_images": result.EncryptedImages, "decrypted_pages": result.DecryptedPages, "plaintext_verified": result.PlaintextVerified,
		"recovery_layout": recovered.Layout, "recovery_iterations": recovered.Iterations, "recovery_state_sha256": recovered.StateSHA256,
		"reference_code_source": "typed-go", "promotion_gate": "complete-sinf-and-ipa-validation",
	}
	document, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return outcome, "", err
	}
	if err := writePrivateFile(filepath.Join(directory, "recovery-report.json"), append(document, '\n')); err != nil {
		return outcome, "", err
	}
	return enrollmentRecoveryOutcome{ModelPath: model, Summary: summary}, selector, nil
}

func copySetupIPA(source, destination string) error {
	f, err := os.Open(source)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("setup IPA must be a regular file")
	}
	out, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, f)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
