package wtmp

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"
)

// parsed is what the parser makes of a file: a line of JSON for each record,
// and what it warns of.
func parsed(t *testing.T, family string, file io.Reader) (lines, warnings []string, err error) {
	t.Helper()
	var buf bytes.Buffer
	w := record.NewWriter(&buf)
	n, err := parseStream(file, family, nil, w, func(format string, args ...interface{}) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	if ferr := w.Flush(); ferr != nil {
		t.Fatal(ferr)
	}
	if lines = slices.Collect(strings.Lines(buf.String())); len(lines) != n {
		t.Fatalf("%d records counted, %d written", n, len(lines))
	}
	return lines, warnings, err
}

// manyLogins is a wtmp of n logins, each a minute after the one before.
func manyLogins(n int) []byte {
	var file []byte
	for i := range n {
		file = append(file, mkUtmp(7, int32(1000+i), fmt.Sprintf("pts/%d", i%7), "ts/0", fmt.Sprintf("user%d", i), "198.51.100.7",
			net.ParseIP("198.51.100.7"), int32(1767225600+60*i), int32(i))...)
	}
	return file
}

// TestBothLayouts: a login reads the same whichever host wrote it, however many
// there are: 25 records of the one have the length of 24 of the other.
func TestBothLayouts(t *testing.T) {
	boot := mkUtmp(2, 0, "~", "~~", "reboot", "6.12.0", nil, 1767225500, 7)
	for name, c := range map[string]struct {
		family string
		file   []byte
		want   int
	}{
		"one login":           {"wtmp", manyLogins(1), 1},
		"two":                 {"utmp", manyLogins(2), 2},
		"9600 bytes on ARM":   {"btmp", manyLogins(24), 24},
		"9600 bytes on x86":   {"wtmp", manyLogins(25), 25},
		"many":                {"wtmp", manyLogins(2000), 2000},
		"empty slots":         {"utmp", slices.Concat(make([]byte, 5*utmpRecLen), boot, make([]byte, 900*utmpRecLen), manyLogins(1)), 2},
		"a clock never set":   {"wtmp", mkUtmp(2, 0, "~", "~~", "reboot", "6.12.0", nil, 17, 123456), 1},
		"no time":             {"utmp", mkUtmp(6, 5, "tty1", "1", "LOGIN", "", nil, 0, 0), 1},
		"no address":          {"wtmp", mkUtmp(7, 5, "tty1", "1", "alice", "", nil, 1767225600, 0), 1},
		"nothing but zeros":   {"utmp", make([]byte, 50*utmpRecLen), 0},
		"nothing":             {"btmp", nil, 0},
		"root's last login":   {lastlogBase, mkLastlog(map[uint32][3]string{0: {"1767225600", "tty1", ""}}), 1},
		"a user's":            {lastlogBase, mkLastlog(map[uint32][3]string{1000: {"1767225600", "pts/0", "ws.example"}}), 1},
		"no terminal":         {lastlogBase, mkLastlog(map[uint32][3]string{0: {"1767225600", "", ""}, 74: {"1767225600", "", ""}, 60000: {"1767225601", "pts/1", "h"}}), 3},
		"no time in lastlog":  {lastlogBase, mkLastlog(map[uint32][3]string{0: {"1767225600", "tty1", ""}, 7: {"", "pts/3", "198.51.100.7"}}), 2},
		"nobody ever":         {lastlogBase, make([]byte, 65535*lastlogLen), 0},
		"nothing in lastlog":  {lastlogBase, nil, 0},
		"a name not in ASCII": {lastlogBase, mkLastlog(map[uint32][3]string{3: {"1767225600", "pts/0", "bücher.example"}}), 1},
	} {
		x86, warnings, err := parsed(t, c.family, bytes.NewReader(c.file))
		if err != nil || len(warnings) > 0 || len(x86) != c.want {
			t.Errorf("%s: %d records, warnings %q, %v", name, len(x86), warnings, err)
		}
		arm, warnings, err := parsed(t, c.family, bytes.NewReader(onARM(c.family, c.file)))
		if err != nil || len(warnings) > 0 || !slices.Equal(arm, x86) {
			t.Errorf("%s: warnings %q, %v; written on ARM\n%son x86\n%s", name, warnings, err, strings.Join(arm, ""), strings.Join(x86, ""))
		}
	}
}

// TestDamagedFiles: damage costs what is damaged, and a warning says so. A file
// that fits neither layout is an error.
func TestDamagedFiles(t *testing.T) {
	noise := bytes.Repeat([]byte{0xA5, 0x5A, 0xC3}, 1000)
	overwritten := func(file []byte, at int) []byte {
		file = bytes.Clone(file)
		copy(file[at:], noise)
		return file
	}
	wiped := func(file []byte, size int) []byte { // the type of every third record
		file = bytes.Clone(file)
		for i := 0; i < len(file); i += 3 * size {
			file[i] = 0
		}
		return file
	}
	x86 := manyLogins(60)
	arm := onARM("wtmp", x86)
	table := mkLastlog(map[uint32][3]string{0: {"1767225600", "tty1", ""}, 20: {"1767225600", "pts/1", "h"}, 1000: {"1767229200", "pts/0", "h"}})
	tableARM := onARM(lastlogBase, table)

	for name, c := range map[string]struct {
		family  string
		file    []byte
		want    int
		warning string
	}{
		"a block overwritten":           {"wtmp", overwritten(x86, 10*384), 52, "8 records that are no login"},
		"a block overwritten, ARM":      {"wtmp", overwritten(arm, 10*400), 52, "8 records that are no login"},
		"the first records overwritten": {"wtmp", overwritten(x86, 0), 52, "8 records that are no login"},
		"cut in a record":               {"wtmp", x86[:10*384+100], 10, "cut short"},
		"cut in a record, ARM":          {"wtmp", arm[:10*400+350], 10, "cut short"},
		"cut to a length that fits x86": {"wtmp", arm[:24*384], 23, "cut short"},
		"cut to a length that fits ARM": {"wtmp", x86[:23*400], 23, "cut short"},
		"types wiped":                   {"wtmp", wiped(x86, 384), 40, "20 records that are no login"},
		"types wiped, ARM":              {"wtmp", wiped(arm, 400), 40, "20 records that are no login"},
		"one login in eight records":    {"wtmp", slices.Concat(noise[:7*384], manyLogins(1)), 1, "7 records that are no login"},
		"a wrong time":                  {"wtmp", slices.Concat(x86, mkUtmp(7, 1, "tty1", "1", "alice", "", nil, 1767225600, -5)), 61, "1 records look damaged"},
		"a table overwritten":           {lastlogBase, overwritten(table, 100*292)[:103*292], 5, "3 records look damaged"},
		"a table cut":                   {lastlogBase, table[:500*292+7], 2, "cut short"},
		"a table cut, ARM":              {lastlogBase, tableARM[:500*296+7], 2, "cut short"},
	} {
		lines, warnings, err := parsed(t, c.family, bytes.NewReader(c.file))
		if err != nil || len(lines) != c.want || !strings.Contains(strings.Join(warnings, "\n"), c.warning) {
			t.Errorf("%s: %d records, warnings %q, %v", name, len(lines), warnings, err)
		}
	}

	for name, file := range map[string][]byte{
		"shifted on x86":       x86[100:],
		"shifted on ARM":       arm[100:],
		"noise":                noise,
		"text":                 bytes.Repeat([]byte("Jan  1 00:00:01 web01 sshd[100]: x\n"), 100),
		"less than a record":   x86[:383],
		"less than one, zeros": make([]byte, 100),
		"mostly noise":         slices.Concat(noise[:2*384], noise[:2*384], noise[:6*384], manyLogins(1)),
		"records of 392 bytes": bytes.Repeat(append(manyLogins(1), make([]byte, 8)...), 40),
		"big-endian":           bytes.Repeat(append([]byte{0, 7, 0, 0, 0, 0, 0, 9}, manyLogins(1)[8:]...), 40),
	} {
		if lines, warnings, err := parsed(t, "wtmp", bytes.NewReader(file)); err == nil {
			t.Errorf("%s: %d records, warnings %q and no error", name, len(lines), warnings)
		}
	}
	for name, file := range map[string][]byte{"shifted": table[50:], "shifted, ARM": tableARM[50:], "noise": noise, "less than a slot": table[:200]} {
		if lines, warnings, err := parsed(t, lastlogBase, bytes.NewReader(file)); err == nil {
			t.Errorf("lastlog, %s: %d records, warnings %q and no error", name, len(lines), warnings)
		}
	}
}

// TestCutCompressedFile: a rotated file that was cut gives what is in front of
// the cut, and says so where the cut leaves whole records, too.
func TestCutCompressedFile(t *testing.T) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range [][]byte{manyLogins(30), manyLogins(30)} {
		if _, err := zw.Write(part); err != nil {
			t.Fatal(err)
		}
		if err := zw.Flush(); err != nil { // the first 30 stand on their own
			t.Fatal(err)
		}
	}
	whole := buf.Len()
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for want, end := range map[int]int{60: whole, 59: whole - 100} {
		zr, err := gzip.NewReader(bytes.NewReader(buf.Bytes()[:end]))
		if err != nil {
			t.Fatal(err)
		}
		lines, warnings, err := parsed(t, "wtmp", zr)
		if err != nil || len(lines) != want || len(warnings) != 1 || !strings.Contains(warnings[0], "cut short") {
			t.Errorf("cut at %d of %d: %d records, warnings %q, %v", end, buf.Len(), len(lines), warnings, err)
		}
	}
}
