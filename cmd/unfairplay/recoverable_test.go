package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRecoverableCommandsHelp(t *testing.T) {
	for _, name := range []string{"decrypt-recoverable", "encrypt"} {
		t.Run(name, func(t *testing.T) {
			c := newRootCommand()
			var b bytes.Buffer
			c.SetOut(&b)
			c.SetErr(&b)
			c.SetArgs([]string{name, "-h"})
			if e := c.Execute(); e != nil {
				t.Fatal(e)
			}
			for _, want := range []string{"--input", "--output", "--model", "--help", ".sinf-recovery"} {
				if !strings.Contains(b.String(), want) {
					t.Fatalf("missing help: %s", want)
				}
			}
		})
	}
}

func TestRecoverableDefaultSuffixHelp(t *testing.T) {
	c := newRecoverableCommand(false)
	if !strings.Contains(c.Flags().Lookup("output").Usage, ".decrypted-recoverable.ipa") {
		t.Fatal("incorrect default suffix")
	}
}

func TestRecoverableFlagCombinationsCheckedBeforeModelLookup(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"encrypt", "--input", "A.ipa", "--destination-ipa", "D.ipa"}, "--destination-ipa requires --credential"},
		{[]string{"encrypt", "--input", "A.ipa", "--credential", "c.bin"}, "--credential for encrypt requires --destination-ipa"},
		{[]string{"decrypt-recoverable", "--input", "A.ipa", "--credential", "c.bin", "--model", "m.bin"}, "use either --model or --credential, not both"},
	} {
		c := newRootCommand()
		var b bytes.Buffer
		c.SetOut(&b)
		c.SetErr(&b)
		c.SetArgs(tc.args)
		if e := c.Execute(); e == nil || e.Error() != tc.want {
			t.Fatalf("%v: want %q, got %v", tc.args, tc.want, e)
		}
	}
}
