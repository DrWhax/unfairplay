package recoverable

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	f "github.com/DrWhax/unfairplay/pkg/fairplay"
	"howett.net/plist"
)

func TestMainLicenseRoutes(t *testing.T) {
	license := credentialLicenseFixture(t, syntheticCredential(), 8)
	other := credentialLicenseFixture(t, syntheticCredential(), 16)
	manifest := func(sources, targets []string) []byte {
		b, err := plist.Marshal(map[string][]string{"SinfPaths": sources, "SinfReplicationPaths": targets}, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const main = "Payload/App.app/SC_Info/App.sinf"
	const replica = "Payload/App.app/PlugIns/Widget.appex/SC_Info/Widget.sinf"
	declared := manifest([]string{"SC_Info/App.sinf"}, []string{"PlugIns/Widget.appex/SC_Info/Widget.sinf"})
	sidecar := make([]byte, 64)
	binary.BigEndian.PutUint32(sidecar[0:], 0x00051607)
	binary.BigEndian.PutUint32(sidecar[4:], 0x00020000)
	for _, tc := range []struct {
		name    string
		members map[string][]byte
		want    string
	}{
		{"main only", map[string][]byte{main: license}, ""},
		{"declared replica", map[string][]byte{main: license, replica: license, "Payload/App.app/SC_Info/Manifest.plist": declared}, ""},
		{"Finder sidecar", map[string][]byte{main: license, "__MACOSX/Payload/App.app/SC_Info/._App.sinf": sidecar}, ""},
		{"missing main", map[string][]byte{replica: license, "Payload/App.app/SC_Info/Manifest.plist": declared}, "source IPA has no main-executable SINF"},
		{"distinct declared replica", map[string][]byte{main: license, replica: other, "Payload/App.app/SC_Info/Manifest.plist": declared}, "source IPA has distinct SINF licenses"},
		{"undeclared replica", map[string][]byte{main: license, replica: license}, "is not at a declared license route"},
		{"stray identical license", map[string][]byte{main: license, "Payload/App.app/Resources/stray.sinf": license}, "is not at a declared license route"},
		{"oversized main", map[string][]byte{main: make([]byte, maxLicenseBytes+1)}, "oversized source SINF"},
		{"oversized replica", map[string][]byte{main: license, replica: make([]byte, maxLicenseBytes+1), "Payload/App.app/SC_Info/Manifest.plist": declared}, "oversized source SINF"},
		{"manifest source mismatch", map[string][]byte{main: license, "Payload/App.app/SC_Info/Manifest.plist": manifest([]string{"SC_Info/Other.sinf"}, nil)}, "source route does not match main executable"},
		{"manifest two sources", map[string][]byte{main: license, "Payload/App.app/SC_Info/Manifest.plist": manifest([]string{"SC_Info/App.sinf", "SC_Info/Other.sinf"}, nil)}, "one source license route"},
		{"manifest escaping route", map[string][]byte{main: license, "Payload/App.app/SC_Info/Manifest.plist": manifest([]string{"SC_Info/App.sinf"}, []string{"../Other.app/SC_Info/App.sinf"})}, "invalid SC_Info manifest license route"},
		{"manifest non-license route", map[string][]byte{main: license, "Payload/App.app/SC_Info/Manifest.plist": manifest([]string{"SC_Info/App.sinf"}, []string{"SC_Info/App.plist"})}, "invalid SC_Info manifest license route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTestIPA(t, t.TempDir(), "App.ipa", tc.members)
			z, err := zip.OpenReader(p)
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			ms, err := members(z)
			if err != nil {
				t.Fatal(err)
			}
			if err = f.OmitAppleDoubleSidecars(ms); err != nil {
				t.Fatal(err)
			}
			got, route, err := mainLicense(ms, "source")
			if tc.want == "" {
				if err != nil || route != main || !bytes.Equal(got, license) {
					t.Fatalf("route %q, error %v", route, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// syntheticThinMachO is a minimal arm64 Mach-O whose LC_ENCRYPTION_INFO_64
// declares cryptsize bytes; zero means an unencrypted component.
func syntheticThinMachO(cryptsize uint32) []byte {
	b := make([]byte, 8192)
	put := func(o int, v uint32) { binary.LittleEndian.PutUint32(b[o:], v) }
	put(0, 0xfeedfacf)
	put(4, 0x0100000c)
	put(16, 1)
	put(20, 24)
	put(32, 0x2c)
	put(36, 24)
	put(40, 4096)
	put(44, cryptsize)
	return b
}

func TestPackRejectsReplicaBesideUnencryptedComponent(t *testing.T) {
	license := credentialLicenseFixture(t, syntheticCredential(), 8)
	manifest, err := plist.Marshal(map[string][]string{
		"SinfPaths":            {"SC_Info/App.sinf"},
		"SinfReplicationPaths": {"PlugIns/W.appex/SC_Info/W.sinf"},
	}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		cryptsize uint32
		want      string
	}{
		{"encrypted component", 4096, ""},
		{"unencrypted component", 0, "beside an unencrypted component"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTestIPA(t, t.TempDir(), "App.ipa", map[string][]byte{
				"Payload/App.app/App":                            syntheticThinMachO(4096),
				"Payload/App.app/SC_Info/App.sinf":               license,
				"Payload/App.app/SC_Info/Manifest.plist":         manifest,
				"Payload/App.app/PlugIns/W.appex/W":              syntheticThinMachO(tc.cryptsize),
				"Payload/App.app/PlugIns/W.appex/SC_Info/W.sinf": license,
			})
			inert, err := f.UnencryptedLicenseRoutes(p)
			if err != nil {
				t.Fatal(err)
			}
			z, err := zip.OpenReader(p)
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			ms, err := members(z)
			if err != nil {
				t.Fatal(err)
			}
			got, mainPath, err := mainLicense(ms, "source")
			if err != nil || !bytes.Equal(got, license) {
				t.Fatalf("declared replica rejected: %v", err)
			}
			err = rejectUnencryptedReplicas(ms, mainPath, inert)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestPackNeverCopiesLicenses(t *testing.T) {
	protected := []string{"Payload/App.app/PlugIns/W.appex/"}
	for _, tc := range []struct {
		name string
		dir  bool
		want packAction
	}{
		{"Payload/App.app/PlugIns/W.appex/SC_Info/W.sinf", false, packDrop},
		{"Payload/App.app/SC_Info/App.sinf", false, packDrop},
		{"Payload/App.app/PlugIns/W.appex/W", false, packCopy},
		{"Payload/App.app/PlugIns/W.appex/", true, packCopy},
		{"Payload/App.app/App", false, packRewrite},
		{"Payload/App.app/SC_Info/", true, packDrop},
		{"iTunesMetadata.plist", false, packDrop},
		{"Payload/App.app/_MASReceipt/receipt", false, packDrop},
	} {
		if got := packMemberAction(tc.name, tc.dir, protected); got != tc.want {
			t.Fatalf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}
