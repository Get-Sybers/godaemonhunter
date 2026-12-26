package main

import (
	"cmp"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// FuzzAssetID: whatever an image says of itself, the strongest identity in its
// manifest is found, and the name made of it is one a file can have.
func FuzzAssetID(f *testing.F) {
	f.Add("WD-WX11A", "{VOL-GUID-02}", "a1b2c3d4", "/etc/passwd")
	f.Add(" ", "", "a1b2c3d4", "x")
	f.Add(strings.Repeat("S/N ", 100), "", "", "")
	f.Add("../../etc", "", "", "")
	f.Add("...", "", "", "")
	safe := regexp.MustCompile(`^[A-Za-z0-9-][A-Za-z0-9._-]{0,248}$`) // with .jsonl 255 bytes
	f.Fuzz(func(t *testing.T, serial, guid, sha, path string) {
		var manifest strings.Builder
		enc := json.NewEncoder(&manifest)
		for _, row := range []map[string]string{
			{"path": "/" + path, "disk_serial": "a file's"},
			{"disk_serial": serial, "volume_guid": guid},
			{"image_sha256": sha, "path": " "},
		} {
			if err := enc.Encode(row); err != nil {
				t.Fatal(err)
			}
		}
		id := readAssetID(strings.NewReader("no json\n" + manifest.String()))
		trimmed := func(s string) string { return strings.TrimSpace(parsertest.Text(s)) }
		if want := cmp.Or(trimmed(serial), trimmed(guid), trimmed(sha)); id != want {
			t.Fatalf("identity %q, want %q", id, want)
		}
		name := sanitizeName(id)
		if !safe.MatchString(name) {
			t.Fatalf("%q as a name is %q", id, name)
		}
		if again := sanitizeName(name); again != name {
			t.Fatalf("%q as a name is %q, and that is %q", id, name, again)
		}
	})
}
