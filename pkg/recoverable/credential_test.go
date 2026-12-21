package recoverable

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f "github.com/DrWhax/unfairplay/pkg/fairplay"
	"howett.net/plist"
)

// syntheticCredential is a public, non-trivial fixture, so the cipher key is
// not the zero key of syntheticModel.
func syntheticCredential() []byte {
	c := make([]byte, 16)
	for i := range c {
		c[i] = byte(0xa0 + i*7)
	}
	return c
}

// credentialEncodedModel is a v2 model whose private-record encoding is the
// plain credential AES-CBC layout: identity codebook and zero mask.
func credentialEncodedModel(credential []byte, user, key uint32) []byte {
	p := syntheticModel()
	binary.LittleEndian.PutUint32(p[48:], user)
	binary.LittleEndian.PutUint32(p[52:], key)
	for i, v := range credential {
		p[56+i] = v ^ 0x30
	}
	return p
}

func credentialLicenseFixture(t *testing.T, credential []byte, tail int) []byte {
	t.Helper()
	license, err := newSINF(credentialEncodedModel(credential, 0x01020304, 0x0a0b0c0d), syntheticMetadata(0, tail))
	if err != nil {
		t.Fatal(err)
	}
	return license
}

// decodeCredentialPrivate decodes the private record with the credential
// layout written out here independently of credentialCipherKey and
// privateRecordIV: AES-128-CBC, key credential^0x30, IV MD5(name || iviv).
func decodeCredentialPrivate(t *testing.T, license, credential []byte) []byte {
	t.Helper()
	fm, err := fields(license)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 16)
	for i := range key {
		key[i] = credential[i] ^ 0x30
	}
	name := license[fm["name"].start:fm["name"].end]
	if end := bytes.IndexByte(name, 0); end >= 0 {
		name = name[:end]
	}
	iv := md5.Sum(append(bytes.Clone(name), license[fm["iviv"].start:fm["iviv"].end]...))
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	priv := license[fm["priv"].start:fm["priv"].end]
	n := len(priv) / 16 * 16
	plain := bytes.Clone(priv[:n])
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(plain, plain)
	return plain
}

func TestCredentialModelAuthenticatesCompleteRecord(t *testing.T) {
	credential := syntheticCredential()
	for _, tail := range []int{8, 16} {
		license := credentialLicenseFixture(t, credential, tail)
		if got := len(license); got > 4096 {
			t.Fatalf("fixture too large: %d", got)
		}
		plain := decodeCredentialPrivate(t, license, credential)
		if !bytes.Equal(plain[:16], privateRecordHeader[:]) || !bytes.Contains(plain, syntheticMetadata(0, tail).ContentKey) {
			t.Fatal("fixture is not credential encoded")
		}
		p, err := credentialModel(credential, license)
		if err != nil {
			t.Fatalf("tail %d: %v", tail, err)
		}
		if binary.LittleEndian.Uint32(p[48:]) != 0x01020304 || binary.LittleEndian.Uint32(p[52:]) != 0x0a0b0c0d {
			t.Fatal("selector not taken from the license")
		}
		if _, err = f.ResolveLogicalKeyWithModel(license, p); err != nil {
			t.Fatal(err)
		}
	}

	license := credentialLicenseFixture(t, credential, 8)
	fm, err := fields(license)
	if err != nil {
		t.Fatal(err)
	}
	priv, rights := fm["priv"], fm["righ"]
	for _, tc := range []struct {
		name   string
		mutate func(sinf, credential []byte) ([]byte, []byte)
	}{
		{"wrong credential", func(s, c []byte) ([]byte, []byte) { c[0] ^= 1; return s, c }},
		{"short credential", func(s, c []byte) ([]byte, []byte) { return s, c[:15] }},
		{"corrupted header", func(s, c []byte) ([]byte, []byte) { s[priv.start] ^= 1; return s, c }},
		// CBC confines this change to later blocks, so the header still decodes.
		{"corrupted body under valid header", func(s, c []byte) ([]byte, []byte) { s[priv.start+40] ^= 1; return s, c }},
		{"corrupted private rights", func(s, c []byte) ([]byte, []byte) { s[priv.start+85] ^= 1; return s, c }},
		{"nonzero trailer", func(s, c []byte) ([]byte, []byte) { s[priv.end-1] = 1; return s, c }},
		{"visible rights changed", func(s, c []byte) ([]byte, []byte) { s[rights.start+5] ^= 1; return s, c }},
		{"oversized", func(s, c []byte) ([]byte, []byte) { return append(s, make([]byte, 4096)...), c }},
		{"malformed", func(s, c []byte) ([]byte, []byte) { return s[:len(s)-1], c }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := tc.mutate(bytes.Clone(license), syntheticCredential())
			if p, err := credentialModel(c, s); err == nil {
				clear(p)
				t.Fatal("accepted")
			}
		})
	}
}

func TestCredentialRestorationUsesModelEncoder(t *testing.T) {
	credential := syntheticCredential()
	destination := credentialLicenseFixture(t, credential, 8)
	p, err := credentialModel(credential, destination)
	if err != nil {
		t.Fatal(err)
	}
	metadata := syntheticMetadata(8192, 16)
	metadata.ContentKey = bytes.Repeat([]byte{0x5c}, 16)
	sinf, err := newSINF(p, metadata)
	if err != nil {
		t.Fatal(err)
	}
	extracted, err := extractMetadata(sinf, p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(extracted.ContentKey, metadata.ContentKey) || !bytes.Equal(extracted.PrivateIV, metadata.PrivateIV) || !bytes.Equal(extracted.RightsTail, metadata.RightsTail) {
		t.Fatal("restored SINF lost recovery material")
	}
	plain := decodeCredentialPrivate(t, sinf, credential)
	if !bytes.Equal(plain[:16], privateRecordHeader[:]) || !bytes.Contains(plain, metadata.ContentKey) {
		t.Fatal("restored SINF is not credential encoded")
	}
	dm, sm := mustFields(t, destination), mustFields(t, sinf)
	for _, k := range []string{"user", "key "} {
		if !bytes.Equal(destination[dm[k].start:dm[k].end], sinf[sm[k].start:sm[k].end]) {
			t.Fatalf("destination %q selector changed", k)
		}
	}
	// The restored license is itself accepted by the credential route.
	if q, err := credentialModel(credential, sinf); err != nil {
		t.Fatal(err)
	} else {
		clear(q)
	}
}

func mustFields(t *testing.T, b []byte) map[string]atom {
	t.Helper()
	m, err := fields(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestReadCredentialRejectsUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	valid := write("valid.bin", syntheticCredential(), 0600)
	if c, err := readCredential(valid); err != nil || len(c) != 16 {
		t.Fatalf("valid credential rejected: %v", err)
	}
	for name, p := range map[string]string{
		"group readable": write("shared.bin", syntheticCredential(), 0640),
		"short":          write("short.bin", make([]byte, 15), 0600),
		"long":           write("long.bin", make([]byte, 17), 0600),
		"directory":      dir,
		"missing":        filepath.Join(dir, "missing.bin"),
	} {
		if _, err := readCredential(p); err == nil {
			t.Fatalf("%s credential accepted", name)
		}
	}
}

// writeTestIPA writes a minimal IPA whose main executable is "App".
func writeTestIPA(t *testing.T, dir, name string, members map[string][]byte) string {
	t.Helper()
	info, err := plist.Marshal(map[string]string{"CFBundleExecutable": "App"}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	file, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(file)
	all := map[string][]byte{"Payload/App.app/Info.plist": info}
	for k, v := range members {
		all[k] = v
	}
	for k, v := range all {
		member, err := w.Create(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = member.Write(v); err != nil {
			t.Fatal(err)
		}
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCredentialModelFromIPA(t *testing.T) {
	dir := t.TempDir()
	credential := syntheticCredential()
	license := credentialLicenseFixture(t, credential, 8)
	credentialPath := filepath.Join(dir, "credential.bin")
	if err := os.WriteFile(credentialPath, credential, 0600); err != nil {
		t.Fatal(err)
	}
	sidecar := make([]byte, 64)
	binary.BigEndian.PutUint32(sidecar[0:], 0x00051607)
	binary.BigEndian.PutUint32(sidecar[4:], 0x00020000)
	ipa := writeTestIPA(t, dir, "finder.ipa", map[string][]byte{
		"Payload/App.app/SC_Info/App.sinf":            license,
		"__MACOSX/Payload/App.app/SC_Info/._App.sinf": sidecar,
	})
	p, err := credentialModelFromIPA(credentialPath, ipa, "destination")
	if err != nil {
		t.Fatal(err)
	}
	clear(p)

	empty := writeTestIPA(t, dir, "empty.ipa", nil)
	for role, want := range map[string]string{"source": "source IPA has no main-executable SINF", "destination": "destination IPA has no main-executable SINF"} {
		if _, err := credentialModelFromIPA(credentialPath, empty, role); err == nil || err.Error() != want {
			t.Fatalf("%s: want %q, got %v", role, want, err)
		}
	}
	other := filepath.Join(dir, "other.bin")
	if err = os.WriteFile(other, bytes.Repeat([]byte{0x31}, 16), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = credentialModelFromIPA(other, ipa, "source"); err == nil || !strings.Contains(err.Error(), "source IPA's SINF") {
		t.Fatalf("wrong credential: %v", err)
	}
}

func TestLicenseSourceSelection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		o       Options
		encrypt bool
		want    string
	}{
		{"decrypt model", Options{ModelPath: "m"}, false, ""},
		{"decrypt credential", Options{CredentialPath: "c"}, false, ""},
		{"encrypt model", Options{ModelPath: "m"}, true, ""},
		{"encrypt credential", Options{CredentialPath: "c", DestinationIPAPath: "d"}, true, ""},
		{"model and credential", Options{ModelPath: "m", CredentialPath: "c"}, false, "use either --model or --credential, not both"},
		{"encrypt model and credential", Options{ModelPath: "m", CredentialPath: "c", DestinationIPAPath: "d"}, true, "use either --model or --credential, not both"},
		{"decrypt destination", Options{CredentialPath: "c", DestinationIPAPath: "d"}, false, "--destination-ipa is only used by encrypt"},
		{"destination without credential", Options{DestinationIPAPath: "d"}, true, "--destination-ipa requires --credential"},
		{"credential without destination", Options{CredentialPath: "c"}, true, "--credential for encrypt requires --destination-ipa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateLicenseSource(tc.o, tc.encrypt)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if tc.want == "" {
				return
			}
			// run rejects the combination before any file is read or created.
			dir := t.TempDir()
			tc.o.InputPath, tc.o.OutputPath = filepath.Join(dir, "in.ipa"), filepath.Join(dir, "out.ipa")
			if _, err := run(tc.o, tc.encrypt); err == nil || err.Error() != tc.want {
				t.Fatalf("run: want %q, got %v", tc.want, err)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Fatal("rejected run created files")
			}
		})
	}
}

func TestCredentialRunFailsBeforeStaging(t *testing.T) {
	dir := t.TempDir()
	credentialPath := filepath.Join(dir, "credential.bin")
	if err := os.WriteFile(credentialPath, syntheticCredential(), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(credentialPath, 0644); err != nil {
		t.Fatal(err)
	}
	empty := writeTestIPA(t, dir, "App.ipa", nil)
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		encrypt bool
		o       Options
		want    string
	}{
		{false, Options{CredentialPath: credentialPath}, "credential must be a private regular 16-byte file"},
		{true, Options{CredentialPath: credentialPath, DestinationIPAPath: empty}, "credential must be a private regular 16-byte file"},
	} {
		tc.o.InputPath, tc.o.OutputPath = empty, filepath.Join(out, "App.out.ipa")
		if _, err := run(tc.o, tc.encrypt); err == nil || err.Error() != tc.want {
			t.Fatalf("want %q, got %v", tc.want, err)
		}
	}
	if err := os.Chmod(credentialPath, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		encrypt bool
		o       Options
		want    string
	}{
		{false, Options{CredentialPath: credentialPath}, "source IPA has no main-executable SINF"},
		{true, Options{CredentialPath: credentialPath, DestinationIPAPath: empty}, "destination IPA has no main-executable SINF"},
	} {
		tc.o.InputPath, tc.o.OutputPath = empty, filepath.Join(out, "App.out.ipa")
		if _, err := run(tc.o, tc.encrypt); err == nil || err.Error() != tc.want {
			t.Fatalf("want %q, got %v", tc.want, err)
		}
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Fatal("credential failure staged files in the output directory")
	}
}
