package recoverable

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"path"
	"strings"

	"howett.net/plist"
)

const maxLicenseBytes = 4096
const maxManifestBytes = 1 << 20

// mainLicense returns the license adjacent to the main executable and its
// route. Other .sinf members are accepted only when they are byte-identical
// replicas at routes declared by the main SC_Info/Manifest.plist, which is
// where restoration writes the destination license again. role labels errors.
func mainLicense(ms map[string]*zip.File, role string) ([]byte, string, error) {
	recoveryPath, err := recoveryMemberPath(ms)
	if err != nil {
		return nil, "", err
	}
	mainPath := strings.TrimSuffix(recoveryPath, "-recovery")
	routes, err := declaredLicenseRoutes(ms, mainPath)
	if err != nil {
		return nil, "", err
	}
	if ms[mainPath] == nil {
		return nil, "", fmt.Errorf("%s IPA has no main-executable SINF", role)
	}
	license, err := readLicense(ms[mainPath], role)
	if err != nil {
		return nil, "", err
	}
	for name, file := range ms {
		if !strings.HasSuffix(name, ".sinf") || name == mainPath {
			continue
		}
		if !routes[name] {
			clear(license)
			return nil, "", fmt.Errorf("%s SINF %q is not at a declared license route", role, name)
		}
		replica, err := readLicense(file, role)
		if err != nil {
			clear(license)
			return nil, "", err
		}
		same := bytes.Equal(replica, license)
		clear(replica)
		if !same {
			clear(license)
			return nil, "", fmt.Errorf("%s IPA has distinct SINF licenses", role)
		}
	}
	return license, mainPath, nil
}

func readLicense(file *zip.File, role string) ([]byte, error) {
	if file.UncompressedSize64 > maxLicenseBytes {
		return nil, fmt.Errorf("oversized %s SINF", role)
	}
	b, err := read(file)
	if err != nil {
		return nil, err
	}
	if len(b) > maxLicenseBytes {
		clear(b)
		return nil, fmt.Errorf("oversized %s SINF", role)
	}
	return b, nil
}

// declaredLicenseRoutes returns the main route and the replica routes declared
// by the main bundle's SC_Info/Manifest.plist. Without a manifest only the
// main route is a license route.
func declaredLicenseRoutes(ms map[string]*zip.File, mainPath string) (map[string]bool, error) {
	routes := map[string]bool{mainPath: true}
	file := ms[path.Join(path.Dir(mainPath), "Manifest.plist")]
	if file == nil {
		return routes, nil
	}
	if file.UncompressedSize64 > maxManifestBytes {
		return nil, errors.New("oversized SC_Info manifest")
	}
	blob, err := read(file)
	if err != nil {
		return nil, err
	}
	var manifest struct {
		Sources []string `plist:"SinfPaths"`
		Targets []string `plist:"SinfReplicationPaths"`
	}
	if _, err = plist.Unmarshal(blob, &manifest); err != nil {
		return nil, err
	}
	root := path.Dir(path.Dir(mainPath))
	if len(manifest.Sources) != 1 {
		return nil, errors.New("SC_Info manifest must declare one source license route")
	}
	for _, rel := range append(manifest.Sources, manifest.Targets...) {
		if path.IsAbs(rel) || strings.Contains(rel, "\\") || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") || !strings.HasSuffix(rel, ".sinf") {
			return nil, errors.New("invalid SC_Info manifest license route")
		}
		routes[path.Join(root, rel)] = true
	}
	if path.Join(root, manifest.Sources[0]) != mainPath {
		return nil, errors.New("SC_Info manifest source route does not match main executable")
	}
	return routes, nil
}

// rejectUnencryptedReplicas rejects source license replicas beside Mach-O
// components without an encrypted range. Restoration writes no license at
// those routes, so such a replica could not be restored for the destination.
func rejectUnencryptedReplicas(ms map[string]*zip.File, mainPath string, inert map[string]bool) error {
	for name := range ms {
		if strings.HasSuffix(name, ".sinf") && name != mainPath && inert[name] {
			return fmt.Errorf("source SINF %q is beside an unencrypted component; restoration cannot recreate it", name)
		}
	}
	return nil
}
