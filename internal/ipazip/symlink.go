package ipazip

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

func validatedSymlinkTarget(file *zip.File) (string, error) {
	if file.Mode()&os.ModeSymlink == 0 {
		return "", nil
	}
	parts := strings.Split(file.Name, "/")
	if len(parts) < 3 || parts[0] != "Payload" || !strings.HasSuffix(parts[1], ".app") ||
		path.Clean(file.Name) != file.Name || file.UncompressedSize64 == 0 || file.UncompressedSize64 > 4096 {
		return "", fmt.Errorf("unsafe symlink member %q", file.Name)
	}
	for _, part := range parts[2:] {
		if part == "SC_Info" {
			return "", fmt.Errorf("symlink in license route %q", file.Name)
		}
	}
	if path.Base(file.Name) == "Info.plist" || strings.EqualFold(path.Base(file.Name), "iTunesMetadata.plist") {
		return "", fmt.Errorf("symlink in app metadata %q", file.Name)
	}
	reader, err := file.Open()
	if err != nil {
		return "", err
	}
	target, err := io.ReadAll(io.LimitReader(reader, 4097))
	closeErr := reader.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if len(target) == 0 || len(target) > 4096 || uint64(len(target)) != file.UncompressedSize64 ||
		path.IsAbs(string(target)) || strings.ContainsAny(string(target), "\\:\x00") {
		return "", fmt.Errorf("unsafe symlink target in %q", file.Name)
	}
	root := path.Join(parts[0], parts[1])
	resolved := path.Clean(path.Join(path.Dir(file.Name), string(target)))
	if !strings.HasPrefix(resolved, root+"/") {
		return "", fmt.Errorf("symlink target escapes app in %q", file.Name)
	}
	return string(target), nil
}

// ValidateSymlinks checks the whole ZIP namespace before symlinks are copied.
// It rejects path aliases, entries nested under links, and link chains that
// leave the app after resolving intermediate directory links.
func ValidateSymlinks(files map[string]*zip.File) error {
	links := make(map[string]string)
	for name, file := range files {
		if file.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := validatedSymlinkTarget(file)
		if err != nil {
			return err
		}
		links[name] = target
	}
	if len(links) == 0 {
		return nil
	}
	canonical := make(map[string]string, len(files))
	for name, file := range files {
		trimmed := strings.TrimSuffix(name, "/")
		if trimmed == "" || path.Clean(trimmed) != trimmed ||
			(strings.HasSuffix(name, "/") && !file.FileInfo().IsDir()) {
			return fmt.Errorf("noncanonical ZIP member %q", name)
		}
		if previous, exists := canonical[trimmed]; exists {
			return fmt.Errorf("ZIP member aliases %q and %q", previous, name)
		}
		canonical[trimmed] = name
		for parent := path.Dir(trimmed); parent != "."; parent = path.Dir(parent) {
			if _, isLink := links[parent]; isLink {
				return fmt.Errorf("ZIP member nested under symlink %q", parent)
			}
		}
	}
	for name, target := range links {
		root := strings.Split(name, "/")[:2]
		pending := strings.Split(path.Dir(name)+"/"+target, "/")
		resolved := make([]string, 0, len(pending))
		expansions := 0
		for len(pending) > 0 {
			part := pending[0]
			pending = pending[1:]
			switch part {
			case "", ".":
				continue
			case "..":
				if len(resolved) <= 2 {
					return fmt.Errorf("symlink target escapes app in %q", name)
				}
				resolved = resolved[:len(resolved)-1]
			default:
				resolved = append(resolved, part)
				if len(resolved) >= 2 && (resolved[0] != root[0] || resolved[1] != root[1]) {
					return fmt.Errorf("symlink target escapes app in %q", name)
				}
				if next, isLink := links[path.Join(resolved...)]; isLink {
					expansions++
					if expansions > len(links) {
						return fmt.Errorf("symlink cycle in %q", name)
					}
					resolved = resolved[:len(resolved)-1]
					pending = append(strings.Split(next, "/"), pending...)
				}
			}
		}
		if len(resolved) < 3 {
			return fmt.Errorf("symlink target escapes app in %q", name)
		}
	}
	return nil
}
