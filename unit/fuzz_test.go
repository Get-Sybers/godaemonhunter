package unit

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// FuzzParseUnit: whatever the text, a unit file gives one record or an error,
// comments change nothing in it, and a command or a time to run it, added to
// the unit, is in the record.
func FuzzParseUnit(f *testing.F) {
	directives := []struct {
		line string
		in   func(unitRecord) []string
	}{
		{"[Service]\nExecStart=", func(r unitRecord) []string { return r.ExecStart }},
		{"[Service]\nExecStartPre=", func(r unitRecord) []string { return r.ExecStartPre }},
		{"[Service]\nExecStartPost=", func(r unitRecord) []string { return r.ExecStartPost }},
		{"[Service]\nExecCondition=", func(r unitRecord) []string { return r.ExecCondition }},
		{"[Service]\nExecReload=", func(r unitRecord) []string { return r.ExecReload }},
		{"[Service]\nExecStop=", func(r unitRecord) []string { return r.ExecStop }},
		{"[Service]\nExecStopPost=", func(r unitRecord) []string { return r.ExecStopPost }},
		{"[Socket]\nExecStartPre=", func(r unitRecord) []string { return r.ExecStartPre }},
		{"[Socket]\nExecStartPost=", func(r unitRecord) []string { return r.ExecStartPost }},
		{"[Socket]\nExecStopPre=", func(r unitRecord) []string { return r.ExecStopPre }},
		{"[Socket]\nExecStopPost=", func(r unitRecord) []string { return r.ExecStopPost }},
		{"[Timer]\nOnCalendar=", func(r unitRecord) []string { return r.OnCalendar }},
		{"[Timer]\nOnActiveSec=", func(r unitRecord) []string { return []string{r.OnActiveSec} }},
		{"[Timer]\nOnBootSec=", func(r unitRecord) []string { return []string{r.OnBootSec} }},
		{"[Timer]\nOnStartupSec=", func(r unitRecord) []string { return []string{r.OnStartupSec} }},
		{"[Timer]\nOnUnitActiveSec=", func(r unitRecord) []string { return []string{r.OnUnitActiveSec} }},
		{"[Timer]\nOnUnitInactiveSec=", func(r unitRecord) []string { return []string{r.OnInactiveSec} }},
	}
	for i := range directives {
		f.Add(svc, uint8(i))
	}
	f.Add("[Timer]\nOnCalendar=daily\nOnCalendar=\nOnCalendar=*-*-* 03:14:00\nOnBootSec=1\nOnStartupSec=2\nOnUnitActiveSec=3\nPersistent=true\nUnit=b.service\n", uint8(0))
	f.Add("[Mount]\r\nWhat=/dev/sdb1\r\nWhere=/data\r\nType=ext4\r\nOptions=noatime\r\n[Install]\nAlias=a b\nAlso=c\nRequiredBy=d\nWantedBy=\n", uint8(1))
	f.Add("; note\n[Unit]\nRequires=a\nWants=b\nBefore=c\nAssertPathExists=!/x\n[Socket]\nListenStream=22\n", uint8(7))
	f.Add("[Service]\nExecStart=/bin/a \\\n# a comment\n  --flag\nUser=x\\\\\nGroup=y \\", uint8(2))

	parse := func(t *testing.T, text string) ([]unitRecord, error) {
		t.Helper()
		recs, err := parsertest.Records[unitRecord](t, 32*(len(text)+16), func(w *record.Writer) (int, error) {
			rec := &unitRecord{Unit: "x.service", UnitType: "service"}
			rec.RecordType = "systemd_unit"
			return parseUnit(strings.NewReader(text), rec, w)
		})
		if (err == nil) != (len(recs) == 1) {
			t.Fatalf("%d records and the error %v", len(recs), err)
		}
		return recs, err
	}
	f.Fuzz(func(t *testing.T, text string, which uint8) {
		if len(text) > parsertest.MaxText {
			return
		}
		recs, err := parse(t, text)
		noted, nerr := parse(t, "# \\\n"+strings.ReplaceAll(text, "\n", "\n; note\n")+"\n# end\n\n")
		if (err == nil) != (nerr == nil) || !reflect.DeepEqual(recs, noted) {
			t.Fatalf("%+v, %v\nwith comments %+v, %v", recs, err, noted, nerr)
		}
		d := directives[int(which)%len(directives)]
		more, err := parse(t, text+"\n\n"+d.line+"added")
		if err != nil {
			t.Fatal(err)
		}
		if got := d.in(more[0]); len(got) == 0 || got[len(got)-1] != "added" {
			t.Fatalf("%sadded is not in the record: %q", d.line, got)
		}
	})
}
