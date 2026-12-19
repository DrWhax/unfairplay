package main

import (
	"os"

	"github.com/DrWhax/unfairplay/internal/fpsync"
	"github.com/spf13/cobra"
)

func newThreeUSyncCommand() *cobra.Command {
	var options fpsync.Options
	command := &cobra.Command{
		Use:   "sync-3u",
		Short: "Run the opt-in 3uTools legacy AirFair registration sync",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			options.Progress = os.Stderr
			result, err := fpsync.Run(command.Context(), options)
			if err != nil {
				return err
			}
			return printJSON(result)
		},
	}
	flags := command.Flags()
	flags.StringVar(&options.UDID, "udid", "", "24-hex device UDID (defaults to the sole USB device)")
	flags.StringVar(&options.ArtifactDirectory, "artifact-dir", "", "New mode-0700 directory for private protocol diagnostics")
	flags.StringVar(&options.InstallIPA, "install-ipa", "", "Install this explicitly supplied IPA after a successful sync")
	flags.BoolVar(&options.AcknowledgeThirdParty, "acknowledge-third-party", false, "Acknowledge sending device-bound FairPlay data to a2-s.3u.com")
	return command
}
