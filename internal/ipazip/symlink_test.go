package ipazip

import (
	"archive/zip"
	"bytes"
	"os"
	"strings"
	"testing"
)

func symlinkFixture(t *testing.T, name, target string) *zip.File {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(os.ModeSymlink | 0o777)
	entry, err := writer.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte(target)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return archive.File[0]
}

func TestValidateSymlink(t *testing.T) {
	const base = "Payload/Test.app/Developer/SDK/usr/include/"
	for _, test := range []struct {
		name, target string
		valid        bool
	}{
		{base + "pthread.h", "pthread/pthread.h", true},
		{base + "nameser.h", "../nameser.h", true},
		{base + "escape.h", "../../../../../../outside", false},
		{base + "absolute.h", "/tmp/outside", false},
		{base + "nul.h", "good\x00bad", false},
		{base + "large.h", strings.Repeat("x", 4097), false},
		{base + "../bad.h", "pthread/pthread.h", false},
		{base + "double//slash.h", "pthread/pthread.h", false},
		{"Payload/Test.app/SC_Info/Test.sinf", "../Test", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := validatedSymlinkTarget(symlinkFixture(t, test.name, test.target))
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v, error=%v", test.valid, err)
			}
		})
	}
}

func TestValidateSymlinkChains(t *testing.T) {
	const root = "Payload/Test.app/"
	for _, test := range []struct {
		name  string
		links map[string]string
		valid bool
	}{
		{"valid directory chain", map[string]string{
			root + "Frameworks/F.framework/Versions/Current": "A",
			root + "Frameworks/F.framework/Headers":          "Versions/Current/Headers",
		}, true},
		{"escape through directory link", map[string]string{
			root + "deep/dir/link": "../../a",
			root + "y":             "deep/dir/link/../../outside",
		}, false},
		{"cycle", map[string]string{
			root + "a": "b", root + "b": "a",
		}, false},
		{"nested member under link", map[string]string{
			root + "dir":       "other",
			root + "dir/child": "elsewhere",
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := make(map[string]*zip.File)
			for name, target := range test.links {
				files[name] = symlinkFixture(t, name, target)
			}
			err := ValidateSymlinks(files)
			if (err == nil) != test.valid {
				t.Fatalf("valid=%v, error=%v", test.valid, err)
			}
		})
	}
}

func TestValidateSymlinksRejectsAliasedRegularMember(t *testing.T) {
	const root = "Payload/Test.app/"
	link := symlinkFixture(t, root+"dir/link", "../target")
	alias := symlinkFixture(t, root+"dir//file", "file")
	alias.FileHeader.SetMode(0o600)
	if err := ValidateSymlinks(map[string]*zip.File{link.Name: link, alias.Name: alias}); err == nil {
		t.Fatal("accepted a noncanonical member alongside a symlink")
	}
}
