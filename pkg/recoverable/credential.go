package recoverable

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	f "github.com/DrWhax/unfairplay/pkg/fairplay"
)

const credentialBytes = 16

// readCredential loads a private 16-byte account credential.
func readCredential(credentialPath string) ([]byte, error) {
	info, err := os.Stat(credentialPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != credentialBytes || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("credential must be a private regular 16-byte file")
	}
	credential, err := os.ReadFile(credentialPath)
	if err != nil {
		return nil, err
	}
	if len(credential) != credentialBytes {
		clear(credential)
		return nil, errors.New("credential must be a private regular 16-byte file")
	}
	return credential, nil
}

// credentialModelFromIPA authenticates the main-executable license of an
// encrypted IPA with the credential and returns the equivalent in-memory v2
// model. role ("source" or "destination") labels errors. The model is never
// written to disk; the caller clears it.
func credentialModelFromIPA(credentialPath, ipaPath, role string) ([]byte, error) {
	credential, err := readCredential(credentialPath)
	if err != nil {
		return nil, err
	}
	defer clear(credential)
	license, err := ipaLicense(ipaPath, role)
	if err != nil {
		return nil, err
	}
	defer clear(license)
	p, err := credentialModel(credential, license)
	if err != nil {
		return nil, fmt.Errorf("credential does not authenticate the %s IPA's SINF: %w", role, err)
	}
	return p, nil
}

// ipaLicense returns the single license of an IPA after excluding Finder
// AppleDouble sidecars and checking every replica route.
func ipaLicense(ipaPath, role string) ([]byte, error) {
	z, err := zip.OpenReader(ipaPath)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	ms, err := members(z)
	if err != nil {
		return nil, err
	}
	if err = f.OmitAppleDoubleSidecars(ms); err != nil {
		return nil, err
	}
	license, _, err := mainLicense(ms, role)
	return license, err
}

// credentialCipherKey is the AES key of the credential-encrypted private
// record. The same relation is used by the macOS SINF converter in
// pkg/fairplay (macos_sinf.go), which derives a credential from a v2 model key.
func credentialCipherKey(credential []byte) [16]byte {
	var key [16]byte
	for i, v := range credential {
		key[i] = v ^ 0x30
	}
	return key
}

// credentialModel expresses a credential-encoded SINF profile as the v2 model
// consumed by the existing encoder and decryptor: the credential cipher key,
// zero private mask and identity codebook, with the license's selector. The
// license is authenticated completely before the model is returned: logical
// key resolution, the itun/vers header, every private atom, geometry, the zero
// trailer, private/visible rights agreement and content-key consistency.
func credentialModel(credential, license []byte) ([]byte, error) {
	if len(credential) != credentialBytes {
		return nil, errors.New("credential length")
	}
	if len(license) > 4096 {
		return nil, errors.New("oversized SINF")
	}
	fm, err := fields(license)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"user", "key "} {
		if a := fm[name]; a.end-a.start != 4 {
			return nil, errors.New("selector geometry")
		}
	}
	p := make([]byte, 4184)
	copy(p, "FPSENR2\x00")
	binary.LittleEndian.PutUint32(p[8:], 2)
	binary.LittleEndian.PutUint32(p[12:], uint32(len(p)))
	binary.LittleEndian.PutUint32(p[48:], binary.BigEndian.Uint32(license[fm["user"].start:]))
	binary.LittleEndian.PutUint32(p[52:], binary.BigEndian.Uint32(license[fm["key "].start:]))
	key := credentialCipherKey(credential)
	copy(p[56:72], key[:])
	clear(key[:])
	for i := 0; i < 16; i++ {
		for j := 0; j < 256; j++ {
			p[88+i*256+j] = byte(j)
		}
	}
	metadata, err := extractMetadata(license, p)
	metadata.clearSecrets()
	if err != nil {
		clear(p)
		return nil, err
	}
	return p, nil
}
