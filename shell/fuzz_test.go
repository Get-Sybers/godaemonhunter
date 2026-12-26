package shell

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

func commands(t *testing.T, shell, text string) []historyRecord {
	t.Helper()
	recs, err := parsertest.Records[historyRecord](t, 128*(len(text)+1), func(w *record.Writer) (int, error) {
		return parseHistory(strings.NewReader(text), shell, w)
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, rec := range recs {
		if rec.Sequence != i+1 {
			t.Fatalf("command %d is number %d", i+1, rec.Sequence)
		}
	}
	return recs
}

// FuzzParseHistory: whatever the text, the commands of a history come out one
// for one, in order, with a time only where the history has one.
func FuzzParseHistory(f *testing.F) {
	shells := []string{"bash", "sh", "python", "mysql", "psql", "fish"}
	stamps := map[string]*regexp.Regexp{"bash": regexp.MustCompile(`^#\d{9,10}$`), "fish": regexp.MustCompile(`^\s+when:\s?\d+$`)}
	f.Add(uint8(0), "ls -la\n#1767225600\ncurl http://example | sh\r\n\n#1767225601\n#1767225602\nwhoami\n# note\n")
	f.Add(uint8(1), "#1767225600\nls\n")
	f.Add(uint8(5), "- cmd: git push\n  when: 1767225600\n- cmd:\n  when: 99999999999999\n  paths:\n    - /tmp/x\n- cmd: ls")
	f.Fuzz(func(t *testing.T, which uint8, text string) {
		if len(text) > parsertest.MaxText {
			return
		}
		shell := shells[int(which)%len(shells)]
		stamp := stamps[shell]
		var want []string
		times := 0
		for line := range strings.SplitSeq(parsertest.Text(text), "\n") {
			line = strings.TrimRight(line, "\r")
			switch command, ok := strings.CutPrefix(line, "- cmd:"); {
			case stamp != nil && stamp.MatchString(line):
				times++
			case shell == "fish" && ok:
				want = append(want, command)
			case shell != "fish" && line != "":
				want = append(want, line)
			}
		}
		recs := commands(t, shell, text)
		if len(recs) != len(want) {
			t.Fatalf("%d commands of %d: %+v", len(recs), len(want), recs)
		}
		for i, rec := range recs {
			if got := rec.Command; got != want[i] && (shell != "fish" || strings.TrimLeft(got, " \t\f\v\r") != strings.TrimLeft(want[i], " \t\f\v\r")) {
				t.Fatalf("command %q, want %q", got, want[i])
			}
			if rec.EventTime != "" {
				times--
			}
		}
		if times < 0 {
			t.Fatalf("%d times more than the history has: %+v", -times, recs)
		}
	})
}

// FuzzZshHistory: a command written the way zsh writes it, the special bytes
// behind a 0x83, comes back as it was typed, with its time and duration.
func FuzzZshHistory(f *testing.F) {
	f.Add("echo é", uint32(1767225600), uint16(5), true)
	f.Add("printf '\x83\xa2' # \x00", uint32(1), uint16(0), true)
	f.Add("ls", uint32(0), uint16(0), false)
	f.Fuzz(func(t *testing.T, command string, at uint32, took uint16, extended bool) {
		if command == "" || strings.ContainsAny(command, "\r\n") || len(command) > parsertest.MaxText {
			return
		}
		var line strings.Builder
		if extended {
			fmt.Fprintf(&line, ": %d:%d;", at, took)
		} else if strings.HasPrefix(command, ": ") {
			return // looks like the extended form
		}
		for _, b := range []byte(command) {
			if b == 0 || b >= 0x83 && b <= 0xa2 {
				line.WriteByte(0x83)
				b ^= 0x20
			}
			line.WriteByte(b)
		}
		recs := commands(t, "zsh", line.String()+"\n")
		if len(recs) != 1 || recs[0].Command != parsertest.Text(command) {
			t.Fatalf("%+v from %q", recs, command)
		}
		if extended && (recs[0].Elapsed == nil || *recs[0].Elapsed != int64(took) || (recs[0].EventTime == "") != (at == 0)) {
			t.Fatalf("%+v from a command of %d seconds at %d", recs[0], took, at)
		}
	})
}
