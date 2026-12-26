package trash

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

func trashed(t *testing.T, text string) ([]trashRecord, error) {
	t.Helper()
	recs, err := parsertest.Records[trashRecord](t, 32*(len(text)+16), func(w *record.Writer) (int, error) {
		return parseTrashinfo(strings.NewReader(text), "", nil, w)
	})
	if (err == nil) != (len(recs) == 1) {
		t.Fatalf("%d records and the error %v", len(recs), err)
	}
	return recs, err
}

// FuzzParseTrashinfo: whatever the text, an info file gives one record with a
// path or an error, and what stands behind its path and date changes nothing:
// the first of each counts.
func FuzzParseTrashinfo(f *testing.F) {
	f.Add(info)
	f.Add("[Trash Info]\r\n# note\r\nDeletionDate=yesterday\r\nPath=no%zzescape\r\nMore=x\r\n")
	f.Add("Path=/a\nDeletionDate=9999-12-31T23:59:59-23:59\n[Trash Info]\nPath=\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > parsertest.MaxText {
			return
		}
		recs, err := trashed(t, text)
		if err != nil {
			return
		}
		if recs[0].OriginalPath == "" {
			t.Fatal("a record without a path")
		}
		more, err := trashed(t, text+"\n[Trash Info]\nPath=/decoy\nDeletionDate=2001-01-01T00:00:00\n")
		if err != nil {
			t.Fatal(err)
		}
		if recs[0].DeletionDateRaw == "" {
			more[0].EventTime, more[0].TimeKind, more[0].DeletionDateRaw = "", "", ""
		}
		if !reflect.DeepEqual(recs, more) {
			t.Fatalf("%+v, with a second path and date %+v", recs[0], more[0])
		}
	})
}

// FuzzTrashedPath: a path written the way the trash specification says comes
// back as it was, with the time it was deleted.
func FuzzTrashedPath(f *testing.F) {
	f.Add("/home/alice/secret plans.docx", uint32(1767225600), true)
	f.Add("100%+é\n\xff?#[]", uint32(1), false)
	f.Fuzz(func(t *testing.T, path string, at uint32, every bool) {
		if path == "" || len(path) > parsertest.MaxText/4 {
			return
		}
		var escaped strings.Builder
		for _, b := range []byte(path) {
			if every || b <= ' ' || b == '%' || b >= 0x7f {
				escaped.WriteString("%" + string("0123456789ABCDEF"[b>>4]) + string("0123456789abcdef"[b&15]))
			} else {
				escaped.WriteByte(b)
			}
		}
		date := time.Unix(int64(at), 0).UTC().Format("2006-01-02T15:04:05")
		recs, err := trashed(t, "[Trash Info]\nPath="+escaped.String()+"\nDeletionDate="+date+"\n")
		if err != nil {
			t.Fatal(err)
		}
		if rec := recs[0]; rec.OriginalPath != parsertest.Text(path) || rec.EventTime != date+".000000Z" {
			t.Fatalf("%+v from %q at %s", rec, path, date)
		}
	})
}
