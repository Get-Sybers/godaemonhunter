package main

// macimage_test.go proves the Mac image run: the first pass stages the
// Data volume's surface, gomount identify shows a System volume beside it,
// the second pass pulls the System volume's version plist and Apple's
// launchd jobs into the same tree, and the run comes out enriched with the
// OS name — every file's Origin naming its own volume.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func macGomountStub(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	stub := filepath.Join(dir, "gomount")
	script := `#!/bin/sh
if [ "$1" = "identify" ]; then
  echo '{"volumes":[{"volume":1,"source":"p1","fstype":"vfat"},{"volume":3,"source":"p2/apfs1","fstype":"apfs","os":"macos (data)"},{"volume":7,"source":"p2/apfs5","fstype":"apfs","os":"macos (system)"}]}'
  exit 0
fi
out=""; vol=""; hash=0
while [ $# -gt 0 ]; do
  case "$1" in --out) out="$2"; shift ;; --volume) vol="$2"; shift ;; --hash) hash=1 ;; esac
  shift
done
echo "vol=${vol:-0} hash=$hash" >> "$(dirname "$0")/hash.log"
[ -n "$out" ] || exit 2
if [ "$vol" = "7" ]; then
  mkdir -p "$out/System/Library/CoreServices" "$out/System/Library/LaunchDaemons"
  printf '<plist version="1.0"><dict><key>ProductName</key><string>macOS</string><key>ProductVersion</key><string>12.7.3</string><key>ProductBuildVersion</key><string>21H1015</string></dict></plist>' > "$out/System/Library/CoreServices/SystemVersion.plist"
  printf '<plist version="1.0"><dict><key>Label</key><string>com.apple.example</string><key>Program</key><string>/usr/libexec/example</string></dict></plist>' > "$out/System/Library/LaunchDaemons/com.apple.example.plist"
  printf '{"path":"","image":"mac.E01","disk_id":"ecf3c5a8-50b0-4d2d-8a6a-ed0c0ea429e9"}\n{"image":"mac.E01","volume":"p2/apfs5","volume_guid":"a7d3a58b-c580-49cf-92c2-54059e9792ed","part_guid":"a0c564ae-2534-433a-97d8-a65d636e205c","part_offset":20480,"path":"/System/Library/CoreServices/SystemVersion.plist","inode":11}\n{"image":"mac.E01","volume":"p2/apfs5","volume_guid":"a7d3a58b-c580-49cf-92c2-54059e9792ed","part_guid":"a0c564ae-2534-433a-97d8-a65d636e205c","part_offset":20480,"path":"/System/Library/LaunchDaemons/com.apple.example.plist","inode":12}\n' > "$out/materialise.jsonl"
  if [ -n "${GOMOUNT_STUB_PARTIAL:-}" ]; then
    echo '{"tool":"gomount","subtool":"materialise","status":"partial","processed":1,"failed":1,"failures":[{"item":"mac.E01","error":"1 file(s) failed to read"}],"exit":3}'; exit 3
  fi
else
  mkdir -p "$out/private/var/db/dslocal/nodes/Default/users" "$out/Library/Preferences/SystemConfiguration"
  printf '<plist version="1.0"><dict><key>name</key><array><string>gl</string></array><key>uid</key><array><string>501</string></array><key>gid</key><array><string>20</string></array></dict></plist>' > "$out/private/var/db/dslocal/nodes/Default/users/gl.plist"
  printf '<plist version="1.0"><dict><key>System</key><dict><key>System</key><dict><key>HostName</key><string>mba.local</string></dict></dict></dict></plist>' > "$out/Library/Preferences/SystemConfiguration/preferences.plist"
  meta='{"path":"","image":"mac.E01","disk_id":"ecf3c5a8-50b0-4d2d-8a6a-ed0c0ea429e9"'
  [ "$hash" = 1 ] && meta=$meta',"image_sha256":"5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e"'
  meta=$meta'}'
  printf '%s\n{"image":"mac.E01","volume":"p2/apfs1","volume_guid":"b1a2c3d4-e5f6-4788-99aa-bbccddeeff00","part_guid":"a0c564ae-2534-433a-97d8-a65d636e205c","part_offset":20480,"path":"/Library/Preferences/SystemConfiguration/preferences.plist","inode":21}\n{"image":"mac.E01","volume":"p2/apfs1","volume_guid":"b1a2c3d4-e5f6-4788-99aa-bbccddeeff00","part_guid":"a0c564ae-2534-433a-97d8-a65d636e205c","part_offset":20480,"path":"/private/var/db/dslocal/nodes/Default/users/gl.plist","inode":22}\n' "$meta" > "$out/materialise.jsonl"
fi
echo '{"tool":"gomount","subtool":"materialise","status":"ok","exit":0}'
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return stub
}

func TestHuntPullsMacSystemVolume(t *testing.T) {
	stub := macGomountStub(t)
	in, out, work := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(in, "mac.E01"), []byte("EVF"), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	code := run(nil, env(map[string]string{
		"GOMOUNT_BIN":              stub,
		"GODAEMONHUNTER_INPUT_DIR": in, "GODAEMONHUNTER_OUT_DIR": out,
		"GODAEMONHUNTER_WORK_DIR": work, "GODAEMONHUNTER_IMAGE": "mac.E01",
	}), &buf)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, buf.String())
	}
	// Layer-2 records are flat (<OUT_DIR>/<subtool>/<asset-id>.jsonl); the Layer-1
	// knowledge store keeps its per-item layout (<OUT_DIR>/knowledge/<image>/<item>/).
	read := func(glob string) []map[string]any {
		files, _ := filepath.Glob(filepath.Join(out, glob))
		if len(files) == 0 {
			t.Fatalf("%s: no record files", glob)
		}
		var rows []map[string]any
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
				var m map[string]any
				if err := json.Unmarshal(line, &m); err != nil {
					t.Fatal(err)
				}
				rows = append(rows, m)
			}
		}
		return rows
	}
	// the OS came off the System volume, and says so
	var osRow map[string]any
	for _, r := range read("knowledge/mac.E01/*/gomachost.jsonl") {
		if r["RecordType"] == "os_release" {
			osRow = r
		}
	}
	if osRow == nil || osRow["PrettyName"] != "macOS 12.7.3 (21H1015)" {
		t.Fatalf("os_release: %v", osRow)
	}
	if origin, _ := osRow["Origin"].(map[string]any); origin["Volume"] != "p2/apfs5" || origin["Image"] != "mac.E01" {
		t.Fatalf("os_release origin: %v", osRow["Origin"])
	}
	// the evidence-asset identity rides the same manifest join: the GPT disk
	// GUID (image-level) and the APFS System volume's own GUID + partition GUID.
	if origin, _ := osRow["Origin"].(map[string]any); origin["DiskID"] != "ecf3c5a8-50b0-4d2d-8a6a-ed0c0ea429e9" ||
		origin["VolumeGUID"] != "a7d3a58b-c580-49cf-92c2-54059e9792ed" ||
		origin["PartGUID"] != "a0c564ae-2534-433a-97d8-a65d636e205c" {
		t.Fatalf("os_release asset identity: %v", osRow["Origin"])
	}
	// ImageSHA256 is hashed once, on the primary (Data) pull; the System
	// volume's rows inherit it as the manifest metadata default, so the System
	// second pass never re-reads the whole image to hash it a second time.
	if origin, _ := osRow["Origin"].(map[string]any); origin["ImageSHA256"] != "5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e" {
		t.Fatalf("os_release ImageSHA256 (metadata default): %v", osRow["Origin"])
	}
	hashLog, err := os.ReadFile(filepath.Join(filepath.Dir(stub), "hash.log"))
	if err != nil {
		t.Fatalf("hash log: %v", err)
	}
	if got := string(hashLog); !strings.Contains(got, "vol=0 hash=1") ||
		!strings.Contains(got, "vol=7 hash=0") || strings.Count(got, "hash=1") != 1 {
		t.Fatalf("expected one --hash pull, on the primary pass only:\n%s", got)
	}
	// Apple's daemon in the system domain, the Data-side files' provenance intact
	// flat Layer-2: one <asset-id>.jsonl (the image has a sha256 but no serial)
	jobs := read("golaunchd/*.jsonl")
	if len(jobs) != 1 || jobs[0]["Label"] != "com.apple.example" || jobs[0]["Domain"] != "system" || jobs[0]["Kind"] != "daemon" {
		t.Fatalf("launchd: %v", jobs)
	}
	users := read("knowledge/mac.E01/*/gomacusers.jsonl")
	if origin, _ := users[0]["Origin"].(map[string]any); origin["Volume"] != "p2/apfs1" {
		t.Fatalf("account origin: %v", users[0]["Origin"])
	}
	// every Layer-2 record is enriched with the host's identity from both volumes
	host, _ := jobs[0]["Host"].(map[string]any)
	if host["Hostname"] != "mba.local" || host["OS"] != "macOS 12.7.3 (21H1015)" {
		t.Fatalf("host block: %v", jobs[0]["Host"])
	}
	// the scratch and its side tree are gone
	entries, _ := os.ReadDir(work)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "mac.E01") {
			t.Fatalf("scratch left behind: %s", e.Name())
		}
	}
}

// TestMacSystemVolumeIncomplete: a file of the System volume that cannot be read
// costs neither the others there nor the word that it is missing.
func TestMacSystemVolumeIncomplete(t *testing.T) {
	t.Setenv("GOMOUNT_STUB_PARTIAL", "1")
	in, out := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(in, "mac.E01"), []byte("EVF"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := hunt(t, nil, map[string]string{
		"GOMOUNT_BIN":              macGomountStub(t),
		"GODAEMONHUNTER_INPUT_DIR": in, "GODAEMONHUNTER_OUT_DIR": out, "GODAEMONHUNTER_WORK_DIR": t.TempDir(),
	})
	if sum.Status != "partial" || sum.Exit != 3 || len(sum.Failures) != 1 || !strings.Contains(sum.Failures[0].Error, "system volume: gomount materialise: 1 file(s)") {
		t.Fatalf("%+v", sum)
	}
	if job := readFlat(t, filepath.Join(out, "golaunchd")); job["Label"] != "com.apple.example" {
		t.Fatalf("launchd: %v", job)
	}
}
