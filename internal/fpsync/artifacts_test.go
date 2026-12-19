package fpsync

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateArtifactsAreNeverOverwritten(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "artifacts")
	sink, err := newArtifactSink(directory)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("artifact directory mode = %v", info.Mode().Perm())
	}
	if err := sink.save("synthetic.bin", []byte("public synthetic data")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "synthetic.bin")
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("artifact mode = %v", info.Mode().Perm())
	}
	if err := sink.save("synthetic.bin", []byte("replacement")); err == nil {
		t.Fatal("existing artifact was overwritten")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "public synthetic data" {
		t.Fatalf("artifact after overwrite attempt = %q, %v", data, err)
	}
	if err := sink.save("../unsafe", []byte("data")); err == nil {
		t.Fatal("unsafe artifact path was accepted")
	}
}

func TestPrivateArtifactDirectoryMustBeNew(t *testing.T) {
	if _, err := newArtifactSink(t.TempDir()); err == nil {
		t.Fatal("existing artifact directory was accepted")
	}
}
