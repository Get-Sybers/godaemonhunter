package syslog

import (
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// FuzzParseLog: whatever the text, each line that is not blank gives one
// record with the line in it, and what the parser takes a line apart into
// stands in the line.
func FuzzParseLog(f *testing.F) {
	const key = "SHA256:AbCdEf0123456789AbCdEf0123456789AbCdEf01234"
	f.Add("Mar  1 22:14:02 web01 sshd[901]: Accepted publickey for alice from 198.51.100.7 port 51234 ssh2: ED25519 "+key+"\n"+
		"Mar  1 22:14:03 web01 sshd[902]: Invalid user bob from 198.51.100.7 port 51235\r\n\n"+
		"Mar  1 22:14:05 web01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id\n", true)
	f.Add("Mar  1 22:15:01 web01 CRON[1002]: (alice) CMD (/home/alice/bin/sync.sh)\n"+
		"Mar  1 22:14:05 web01 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)\n", false)
	f.Add("2026-03-01T22:14:03.123456+02:00 web01 rsyslogd: HUPed\n  continuation\n9999-12-31T23:59:59-01:00 h i: m\n", false)
	f.Add("<13>1 2026-03-01T20:14:04Z web01 app 4321 - - started\n<13>1 - - - - - [a b=\"c\"] m\n", true)
	f.Add("Fri Mar  1 00:50:11.543 <kernel> en0: link up\nFeb 29 10:00:00 h x: a day the year before does not have\n", true)

	zone := time.FixedZone("", 2*3600)
	f.Fuzz(func(t *testing.T, log string, local bool) {
		if len(log) > parsertest.MaxText {
			return
		}
		var loc *time.Location
		if local {
			loc = zone
		}
		recs, err := parsertest.Records[syslogRecord](t, 256*(len(log)+1), func(w *record.Writer) (int, error) {
			return parseLog(strings.NewReader(log), ref, loc, w)
		})
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(log, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if len(recs) == 0 {
				t.Fatalf("no record for line %d, %q", i+1, line)
			}
			rec := recs[0]
			recs = recs[1:]
			if rec.Line != i+1 || rec.Raw != parsertest.Text(strings.TrimRight(line, "\r")) {
				t.Fatalf("line %d, %q, came out as line %d, %q", i+1, line, rec.Line, rec.Raw)
			}
			for _, part := range []string{rec.Message, rec.Hostname, rec.Ident, rec.Username, rec.Command, rec.IPAddress} {
				if !strings.Contains(rec.Raw, part) {
					t.Fatalf("%q does not stand in %q", part, rec.Raw)
				}
			}
		}
		if len(recs) > 0 {
			t.Fatalf("%d records too many: %+v", len(recs), recs[0])
		}
	})
}
