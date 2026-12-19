package fpsync

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateInstallIPA(t *testing.T) {
	if err := validateInstallIPA(""); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	wrongExtension := filepath.Join(directory, "App.zip")
	if err := os.WriteFile(wrongExtension, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateInstallIPA(wrongExtension); err == nil {
		t.Fatal("non-IPA install input was accepted")
	}
	empty := filepath.Join(directory, "Empty.ipa")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateInstallIPA(empty); err == nil {
		t.Fatal("empty IPA install input was accepted")
	}
	valid := filepath.Join(directory, "Synthetic.ipa")
	if err := os.WriteFile(valid, []byte("public synthetic fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateInstallIPA(valid); err != nil {
		t.Fatal(err)
	}
}

func TestUint32ValueRejectsUnknownTypes(t *testing.T) {
	if value, err := uint32Value(uint64(42), "value"); err != nil || value != 42 {
		t.Fatalf("uint32 value = %d, %v", value, err)
	}
	for _, value := range []any{int64(-1), uint64(1 << 32), "42", true} {
		if _, err := uint32Value(value, "value"); err == nil {
			t.Fatalf("invalid uint32 value %#v accepted", value)
		}
	}
}
