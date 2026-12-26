package launchd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
	"github.com/Get-Sybers/godaemonhunter/internal/proplist"
)

// FuzzParseByFamily: whatever the path and the bytes, a job file gives one
// record that lists every key of the job, an override table one record for each
// label, and a file that is neither an error and nothing else.
func FuzzParseByFamily(f *testing.F) {
	const (
		job       = "Users/gl/Library/LaunchAgents/org.example.agent.plist"
		overrides = "private/var/db/com.apple.xpc.launchd/disabled.501.plist"
	)
	f.Add(job, []byte(agent))
	f.Add("System/Library/LaunchDaemons/x.plist", parsertest.BinaryPlist(map[string]any{
		"Label": "x", "Program": "/bin/sh", "ProgramArguments": []any{"/bin/sh", "-c", "id"}, "RunAtLoad": true,
		"KeepAlive": map[string]any{"SuccessfulExit": false}, "StartInterval": 60, "Nice": 1.0, "Umask": []byte{1},
		"StartCalendarInterval": []any{map[string]any{"Hour": 3, "Minute": 0, "Second": 1}, "daily"},
		"EnvironmentVariables":  map[string]any{"PATH": "/usr/bin", "N": 1},
		"MachServices":          map[string]any{"x.xpc": true}, "WatchPaths": "/tmp",
	}))
	f.Add(job, []byte("../../../Library/Apple/System/Library/LaunchAgents/com.apple.x.plist\n"))
	f.Add("private/var/root/Library/LaunchAgents/.plist", []byte("<plist><dict/></plist>"))
	f.Add(overrides, parsertest.BinaryPlist(map[string]any{"com.apple.ftpd": true, "com.apple.Siri.agent": false, "odd": "no"}))

	f.Fuzz(func(t *testing.T, rel string, data []byte) {
		_, _, owner := location(rel)
		if owner != "" && !strings.Contains(strings.ToLower("/"+rel+"/"), strings.ToLower("/"+owner+"/")) {
			t.Fatalf("owner %q of %q", owner, rel)
		}
		family := classify(rel)
		if family == "" {
			family = "job"
		}
		recs, err := parsertest.Records[jobRecord](t, 2*parsertest.PlistText(len(data)+len(rel)), func(w *record.Writer) (int, error) {
			return parseByFamily(bytes.NewReader(data), family, rel, w)
		})
		if err != nil {
			if len(recs) > 0 {
				t.Fatalf("%d records and the error %v", len(recs), err)
			}
			return
		}
		if family == "job" && len(recs) != 1 {
			t.Fatalf("%d records of one job", len(recs))
		}
		if family == "job" && recs[0].LinkTarget != "" {
			return // the file is a link's text
		}
		d, err := proplist.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		names := len(recs)
		if family == "job" {
			names = len(recs[0].Keys)
		}
		if names != len(d) {
			t.Fatalf("%d of %d keys: %+v", names, len(d), recs)
		}
	})
}
