package main

import (
	"path/filepath"
	"strings"

	"github.com/DrWhax/unfairplay/pkg/recoverable"
	"github.com/spf13/cobra"
)

func newRecoverableCommand(encrypt bool) *cobra.Command {
	var o recoverable.Options
	name, short, suffix := "decrypt-recoverable", "Decrypt an IPA and retain its application recovery key", ".decrypted-recoverable.ipa"
	if encrypt {
		name = "encrypt"
		short = "Restore an enhanced IPA using a destination model or credential"
		suffix = ".encrypted.ipa"
	}
	long := short + ".\n\nThe enhanced IPA stores one versioned <executable>.sinf-recovery in the main SC_Info.\nSource application fields, private IV and full rights trailer are preserved.\nEncryption removes the recovery file and creates destination SINF licenses.\nOlder key-only and two-file recovery archives must be regenerated.\nOriginal unencrypted components are preserved. Outputs must be new files.\nCurrently supports one source license and game content with medi=128."
	if encrypt {
		long += "\nEncryption needs no source account model or external decryption report.\nUse a v2 destination model, or --credential with --destination-ipa."
	} else {
		long += "\nUse a matching source model or --credential. Credential mode creates no saved enrollment model."
	}
	long += "\nA saved model directory must contain exactly one model; otherwise use --model."
	c := &cobra.Command{Use: name, Short: short, Args: cobra.NoArgs, Long: long, RunE: func(_ *cobra.Command, _ []string) error {
		// Reject flag combinations before resolving the default model path, so
		// the error names the actual mistake.
		e := recoverable.ValidateLicenseSource(o, encrypt)
		if e != nil {
			return e
		}
		if o.CredentialPath == "" {
			mp, selectErr := selectedModelPath(o.ModelPath)
			if selectErr != nil {
				return selectErr
			}
			o.ModelPath = mp
		}
		if o.OutputPath == "" {
			o.OutputPath = strings.TrimSuffix(o.InputPath, filepath.Ext(o.InputPath)) + suffix
		}
		var r recoverable.Result
		if encrypt {
			r, e = recoverable.Encrypt(o)
		} else {
			r, e = recoverable.Decrypt(o)
		}
		if e != nil {
			return e
		}
		return printJSON(r)
	}}
	c.Flags().StringVar(&o.InputPath, "input", "", "Input IPA")
	c.Flags().StringVar(&o.OutputPath, "output", "", "New output IPA (default: input stem"+suffix+")")
	c.Flags().StringVar(&o.ModelPath, "model", "", "Enrollment model file or directory (default: saved models)")
	c.Flags().StringVar(&o.CredentialPath, "credential", "", "Private 16-byte account credential instead of an enrollment model")
	if encrypt {
		c.Flags().StringVar(&o.DestinationIPAPath, "destination-ipa", "", "Encrypted IPA from the destination account, used to validate the credential and select its license route")
	}
	_ = c.MarkFlagRequired("input")
	return c
}
