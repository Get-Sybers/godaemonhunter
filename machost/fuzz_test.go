package machost

import (
	"bytes"
	"maps"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
	"github.com/Get-Sybers/godaemonhunter/internal/proplist"
)

// FuzzParseByFamily: whatever the bytes, a property list gives the records of
// its family, each saying something, or an error and no record.
func FuzzParseByFamily(f *testing.F) {
	families := []string{"os_release", "hostname", "globalprefs"}
	f.Add(uint8(0), parsertest.BinaryPlist(map[string]any{
		"ProductName": "macOS", "ProductVersion": "12.7.3", "ProductBuildVersion": "21H1015", "n": 1,
	}))
	names := map[string]any{"HostNames": map[string]any{"LocalHostName": "mba"}}
	f.Add(uint8(1), parsertest.BinaryPlist(map[string]any{
		"Model":  "MacBookAir7,2",
		"System": map[string]any{"Network": names, "System": map[string]any{"ComputerName": "Georg’s MacBook Air"}},
	}))
	f.Add(uint8(1), []byte(`<plist version="1.0"><dict><key>System</key><dict><key>Network</key><dict><key>HostNames</key><dict>`+
		`<key>LocalHostName</key><string>mba</string></dict></dict></dict></dict></plist>`))
	f.Add(uint8(2), parsertest.BinaryPlist(map[string]any{
		"AppleLanguages": []any{"en-EE"}, "AppleLocale": "en_EE", "Country": "EE",
		"com.apple.TimeZonePref.Last_Selected_City": []any{"59.43389", "24.72806", "0", "Europe/Tallinn", "EE", "Tallinn", "Estonia"},
	}))

	f.Fuzz(func(t *testing.T, family uint8, data []byte) {
		name := families[int(family)%len(families)]
		recs, err := parsertest.Records[hostRecord](t, 2*parsertest.PlistText(len(data)), func(w *record.Writer) (int, error) {
			return parseByFamily(bytes.NewReader(data), name, w)
		})
		if (err == nil) == (len(recs) == 0) {
			t.Fatalf("%d records and the error %v", len(recs), err)
		}
		for _, rec := range recs {
			switch rec.RecordType {
			case "os_release":
				d, err := proplist.Decode(data)
				if err != nil || rec.Name+rec.VersionID == "" {
					t.Fatalf("%+v, %v", rec, err)
				}
				keys := map[string]bool{} // two that are not UTF-8 can come out as one
				for k := range d {
					keys[parsertest.Text(k)] = true
				}
				if !maps.EqualFunc(rec.Fields, keys, func(string, bool) bool { return true }) {
					t.Fatalf("fields %q of a file with the keys %v", rec.Fields, keys)
				}
			case "hostname":
				if rec.Hostname+rec.Model == "" {
					t.Fatal("no name and no model")
				}
			case "timezone":
				if rec.Timezone == "" {
					t.Fatal("no time zone")
				}
			case "locale":
				if rec.Lang+rec.Country == "" {
					t.Fatal("no locale")
				}
			default:
				t.Fatalf("a record of type %q", rec.RecordType)
			}
		}
	})
}
