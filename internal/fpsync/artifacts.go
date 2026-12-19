package fpsync

import (
	"fmt"
	"os"
	"path/filepath"
)

type artifactSink interface {
	save(name string, data []byte) error
}

type discardedArtifacts struct{}

func (discardedArtifacts) save(string, []byte) error { return nil }

type privateArtifacts struct {
	directory string
}

func newArtifactSink(directory string) (artifactSink, error) {
	if directory == "" {
		return discardedArtifacts{}, nil
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		return nil, fmt.Errorf("create private artifact directory: %w", err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		return nil, fmt.Errorf("inspect private artifact directory: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("private artifact directory must have mode 0700")
	}
	return privateArtifacts{directory: directory}, nil
}

func (a privateArtifacts) save(name string, data []byte) (returnErr error) {
	if name == "" || filepath.Base(name) != name || filepath.Clean(name) != name {
		return fmt.Errorf("unsafe private artifact name %q", name)
	}
	path := filepath.Join(a.directory, name)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	created := true
	defer func() {
		_ = file.Close()
		if returnErr != nil && created {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	created = false
	return nil
}
