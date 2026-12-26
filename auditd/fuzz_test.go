package auditd

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

func nowarn(string, ...interface{}) {}

// events parses an audit log.
func events(t *testing.T, log string) ([]auditEvent, error) {
	t.Helper()
	return parsertest.Records[auditEvent](t, 64*(len(log)+64), func(w *record.Writer) (int, error) {
		return parseAudit(strings.NewReader(log), nil, w, nowarn)
	})
}

// FuzzParseAudit: whatever the text, every audit record in it is part of one
// event, and a log without any is an error.
func FuzzParseAudit(f *testing.F) {
	f.Add(fixture)
	f.Add("node=srv02 type=SYSCALL msg=audit(1767225800.001:44): arch=c000003e syscall=257 key=(null)\x1dARCH=x86_64\r\n\n" +
		"no record\ntype=EOE msg=audit(1767225800.001:44):")
	f.Add("type=BPRM_FCAPS msg=audit(5.1:9): fp=0000000000000000 pe=0000003fffffffff cmd=6C73202D6C61\n")
	f.Add("type=EXECVE msg=audit(5.1:9): argc=99999999999 a0=\"sh\" a1=2D63\n")
	f.Fuzz(func(t *testing.T, log string) {
		if len(log) > parsertest.MaxText {
			return
		}
		evs, err := events(t, log)
		records, inEvents := 0, 0
		for line := range strings.SplitSeq(log, "\n") {
			if headRe.MatchString(strings.TrimRight(line, "\r")) {
				records++
			}
		}
		for _, e := range evs {
			inEvents += len(e.Types)
		}
		if inEvents != records {
			t.Fatalf("%d records, %d of them in events", records, inEvents)
		}
		if err != nil && records > 0 || err == nil && records == 0 && strings.TrimSpace(log) != "" {
			t.Fatalf("%d records and the error %v", records, err)
		}
	})
}

// FuzzExecve: the arguments of a command, logged the way the kernel does, come
// back as they were, however long they are and whatever they hold.
func FuzzExecve(f *testing.F) {
	f.Add("ls\x00-la\x00/home/alice", uint8(255))
	f.Add("sh\x00-c\x00cd /tmp; ./payload \"$1\" &\x00\x00 \x00x", uint8(20))
	f.Add("printf\x00\xff\xfe\n", uint8(3))
	f.Fuzz(func(t *testing.T, args string, room uint8) {
		if len(args) > 4096 {
			return
		}
		argv := strings.Split(args, "\x00")
		log := execve(argv, int(room)+1)
		if strings.Count(log, "\n") > 512 {
			return // more records than parseAudit puts into one event
		}
		evs, err := events(t, log)
		if err != nil || len(evs) != 1 {
			t.Fatalf("%d events, %v", len(evs), err)
		}
		for i := range argv {
			argv[i] = parsertest.Text(argv[i])
		}
		if !slices.Equal(evs[0].Argv, argv) {
			t.Fatalf("argv %q, want %q, from\n%s", evs[0].Argv, argv, log)
		}
	})
}

// execve logs argv as audit_log_execve_info in the kernel's auditsc.c does. A
// record has room for so many characters of values: an argument that does not
// fit goes on in the next record, in numbered pieces.
func execve(argv []string, room int) string {
	const head = "type=EXECVE msg=audit(1767225600.123:42):"
	var log strings.Builder
	fmt.Fprintf(&log, "%s argc=%d", head, len(argv))
	left := room
	for i, arg := range argv {
		quoted := !strings.ContainsFunc(arg, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' })
		value := func(s string) string {
			if quoted {
				return `"` + s + `"`
			}
			return strings.ToUpper(hex.EncodeToString([]byte(s)))
		}
		if len(arg) <= left {
			fmt.Fprintf(&log, " a%d=%s", i, value(arg))
			left -= len(arg)
			continue
		}
		fmt.Fprintf(&log, " a%d_len=%d", i, len(arg))
		for piece := 0; arg != ""; piece++ {
			if left == 0 {
				log.WriteString("\n" + head)
				left = room
			}
			n := min(left, len(arg))
			fmt.Fprintf(&log, " a%d[%d]=%s", i, piece, value(arg[:n]))
			arg, left = arg[n:], left-n
		}
	}
	return log.String() + "\n"
}
