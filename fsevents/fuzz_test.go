package fsevents

import (
	"bytes"
	"encoding/binary"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// FuzzParseDLS: whatever the bytes, every record is in the log as it was
// written, and a log cut short gives the records in front of the cut.
func FuzzParseDLS(f *testing.F) {
	v1 := page("1SLD", append(rec(".fseventsd/sl-compat", 58278, 0x01000000, 0, false), rec("", 1, 0, 0, false)...))
	v2 := page("2SLD", append(rec("Users/gl/a.txt", 100, 0x01000000, 999, true), rec("Users/gl/b.txt", 101, 0x10000000, 1000, true)...))
	v3 := page("3SLD", append(rec("private/tmp/x", 102, 0x02000000, 7, true), 0, 0, 0, 1))
	f.Add(bytes.Join([][]byte{v2, v1, v3}, nil), uint16(60))
	f.Add(append(bytes.Clone(v2), "no page"...), uint16(20))
	unsized := bytes.Clone(v2)
	binary.LittleEndian.PutUint32(unsized[8:], 0)
	f.Add(append(unsized, v1...), uint16(0))

	// parse reads a log that ends in end: io.EOF, or what a cut gzip file gives
	parse := func(t *testing.T, dls []byte, end error) ([]fseventRecord, error) {
		t.Helper()
		return parsertest.Records[fseventRecord](t, 32*len(dls), func(w *record.Writer) (int, error) {
			return parseDLS(io.MultiReader(bytes.NewReader(dls), iotest.ErrReader(end)), w)
		})
	}
	f.Fuzz(func(t *testing.T, dls []byte, cut uint16) {
		if len(dls) > 64<<10 {
			return // every record is looked for in all of the log
		}
		recs, err := parse(t, dls, io.EOF)
		for _, r := range recs {
			if r.Path == "" {
				t.Fatal("a record without a path")
			}
			if strings.ContainsRune(r.Path, '\uFFFD') {
				continue // the path was not UTF-8 and came out replaced
			}
			stored := rec(r.Path, r.EventID, r.Flags, r.NodeID, r.NodeID != 0)
			if !bytes.Contains(dls, stored) {
				t.Fatalf("%+v is not in the log", r)
			}
		}
		if int(cut) > len(dls) {
			return
		}
		part, cutErr := parse(t, dls[:cut], io.ErrUnexpectedEOF)
		if len(part) > len(recs) || len(part) > 0 && !reflect.DeepEqual(part, recs[:len(part)]) || err == nil && cutErr != nil {
			t.Fatalf("cut at %d: %+v, %v; whole: %+v, %v", cut, part, cutErr, recs, err)
		}
	})
}
