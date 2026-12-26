package parsertest

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/record"
)

type row struct {
	record.Envelope
	Name string `json:"Name"`
}

// recorder stands in for the test Records reports to: Fatalf ends the call.
type recorder struct {
	testing.TB
	failure string
}

func (r *recorder) Helper() {}

func (r *recorder) Fatalf(format string, args ...any) {
	r.failure = fmt.Sprintf(format, args...)
	panic(r)
}

// broken runs Records over parse and returns what it reported, "" for nothing.
func broken(t *testing.T, parse func(w *record.Writer) (int, error)) string {
	t.Helper()
	r := &recorder{TB: t}
	func() {
		defer func() {
			if p := recover(); p != nil && p != any(r) {
				panic(p)
			}
		}()
		_, _ = Records[row](r, 200, parse)
	}()
	return r.failure
}

func TestRecordsReturnsWhatWasWritten(t *testing.T) {
	stop := errors.New("stopped")
	recs, err := Records[row](t, 1000, func(w *record.Writer) (int, error) {
		for _, name := range []string{"one", "two"} {
			rec := &row{Name: name}
			rec.RecordType = "row"
			if err := w.Write(rec); err != nil {
				return 0, err
			}
		}
		return 2, stop
	})
	if !errors.Is(err, stop) || len(recs) != 2 || recs[0].Name != "one" || recs[1].Name != "two" {
		t.Fatalf("%v, %v", recs, err)
	}
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{"é <&>": "é <&>", "a\xff\xfeb": "a\uFFFD\uFFFDb"} {
		if got := Text(in); got != want {
			t.Errorf("%q reads back as %q, want %q", in, got, want)
		}
	}
}

func TestRecordsReportsABrokenPromise(t *testing.T) {
	runs := 0
	one := func(w *record.Writer, env record.Envelope, name string) (int, error) {
		return 1, w.Write(&row{Envelope: env, Name: name})
	}
	cases := map[string]struct {
		parse func(w *record.Writer) (int, error)
		want  string
	}{
		"another answer": {func(w *record.Writer) (int, error) {
			runs++
			return one(w, record.Envelope{RecordType: "row"}, fmt.Sprint(runs))
		}, "two runs differ"},
		"a wrong count": {func(w *record.Writer) (int, error) {
			_, err := one(w, record.Envelope{RecordType: "row"}, "x")
			return 2, err
		}, "counts 2 records and wrote 1"},
		"no end": {func(w *record.Writer) (int, error) {
			return one(w, record.Envelope{RecordType: "row"}, strings.Repeat("x", 200))
		}, "want 200 at most"},
		"no type": {func(w *record.Writer) (int, error) {
			return one(w, record.Envelope{}, "x")
		}, "without a RecordType"},
		"a year out of the layout": {func(w *record.Writer) (int, error) {
			return one(w, record.Envelope{RecordType: "row", EventTime: "10000-01-01T00:00:00.000000Z", TimeKind: "event"}, "x")
		}, "EventTime"},
		"a time of no kind": {func(w *record.Writer) (int, error) {
			return one(w, record.Envelope{RecordType: "row", EventTime: "2026-01-01T00:00:00.000000Z"}, "x")
		}, "EventTime"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := broken(t, c.parse); !strings.Contains(got, c.want) {
				t.Errorf("reported %q, want %q", got, c.want)
			}
		})
	}
}
