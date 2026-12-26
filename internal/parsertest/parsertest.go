// Package parsertest holds a parser to what every parser of this module
// promises, whatever its input. The fuzz tests of the parser packages share
// it; nothing the tool ships imports it.
package parsertest

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/Get-Sybers/gopinfo/record"
	"github.com/Get-Sybers/gopinfo/tstamp"
)

// MaxText is the longest text to hand a parser that reads lines: the shortest
// limit one of them has for a line, bufio.Scanner's own. A file with a longer
// line is an error, whatever else it holds.
const MaxText = 64<<10 - 1

// Records runs parse twice over the same input. It returns the records the
// parser wrote, read back from their JSON lines, and the error it ended with.
// The test fails unless
//
//   - the second run writes the same bytes and ends the same way,
//   - it writes no more than most bytes,
//   - the count the parser returns is the number of records it wrote,
//   - every record reads back and names its RecordType,
//   - every EventTime is in the envelope's one layout and has a TimeKind.
func Records[T any, R interface {
	*T
	record.Record
}](t testing.TB, most int, parse func(w *record.Writer) (int, error)) ([]T, error) {
	t.Helper()
	first, n, err := run(t, parse)
	if len(first) > most {
		t.Fatalf("the parser wrote %d bytes, want %d at most", len(first), most)
	}
	second, _, again := run(t, parse)
	if !bytes.Equal(first, second) || text(err) != text(again) {
		t.Fatalf("two runs differ:\n%s(%v)\n%s(%v)", first, err, second, again)
	}
	recs := make([]T, 0, n)
	for line := range bytes.Lines(first) {
		var rec T
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("the record does not read back: %v\n%s", err, line)
		}
		env := R(&rec).Env()
		if env.RecordType == "" {
			t.Fatalf("a record without a RecordType: %s", line)
		}
		if env.EventTime != "" {
			if _, err := time.Parse(tstamp.ISO8601Layout, env.EventTime); err != nil || env.TimeKind == "" {
				t.Fatalf("EventTime %q, TimeKind %q: %s", env.EventTime, env.TimeKind, line)
			}
		}
		recs = append(recs, rec)
	}
	if len(recs) != n {
		t.Fatalf("the parser counts %d records and wrote %d", n, len(recs))
	}
	return recs, err
}

// Text is s the way a record gives it back: JSON has a replacement character
// for each byte that is not UTF-8.
func Text(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return s
	}
	var out string
	if err := json.Unmarshal(b, &out); err != nil {
		return s
	}
	return out
}

func run(t testing.TB, parse func(w *record.Writer) (int, error)) ([]byte, int, error) {
	t.Helper()
	var out bytes.Buffer
	w := record.NewWriter(&out)
	n, err := parse(w)
	if ferr := w.Flush(); ferr != nil {
		t.Fatal(ferr)
	}
	return out.Bytes(), n, err
}

func text(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
