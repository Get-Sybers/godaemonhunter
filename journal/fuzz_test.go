package journal

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"

	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// systemdXZ compresses the way systemd does: a small dictionary, no checksum.
func systemdXZ(t testing.TB, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := xz.WriterConfig{DictCap: 1 << 20, NoCheckSum: true}.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// smallJournal is a journal of both layouts' every object: two arrays, three
// entries, data in all four forms, and one value two entries share.
func smallJournal(t testing.TB, compact bool) []byte {
	b := newJB(compact)
	host := b.addData([]byte("_HOSTNAME=web01"), 0)
	first := b.addEntry(1, 1767225600000000, 5, []uint64{
		host,
		b.addData([]byte("SYSLOG_IDENTIFIER=sshd"), 0),
		b.addData(lz4Payload(t, "MESSAGE=Accepted password for alice from 198.51.100.7 port 51234 ssh2"), objFlagLZ4),
		b.addData([]byte("BLOB=\xff\xfe\x01"), 0),
	})
	second := b.addEntry(2, 1767225601000000, 6, []uint64{
		host,
		b.addData(zstdPayload(t, "MESSAGE="+strings.Repeat("again ", 20)), objFlagZSTD),
		b.addData(systemdXZ(t, "_CMDLINE=/usr/bin/daemon --flag --flag --flag"), objFlagXZ),
	})
	third := b.addEntry(3, 1767225602000000, 7, []uint64{b.addData([]byte("MESSAGE=last"), 0)})
	head := b.addEntryArray(0, []uint64{first, second})
	b.link(head, b.addEntryArray(0, []uint64{third, 0}))
	return b.finish(head, 3, fCompressedLZ4|fCompressedXZ|fCompressedZSTD)
}

// FuzzParseEntries: whatever the bytes, the walk ends, it keeps what it read,
// it says when entries are missing, and what it writes stays in proportion to
// the file.
func FuzzParseEntries(f *testing.F) {
	f.Add(smallJournal(f, false))
	f.Add(smallJournal(f, true))
	f.Fuzz(func(t *testing.T, img []byte) {
		if len(img) > 16<<10 {
			return // it may unfold to a thousand times that
		}
		warnings := 0
		// a field is six times as long when it is all control characters, and the last one read may pass the limit
		recs, err := parsertest.Records[journalRecord](t, 6*(maxUnfold*(len(img)+1)+maxDataPayload), func(w *record.Writer) (int, error) {
			return parseEntries(bytes.NewReader(img), int64(len(img)), nil, w, func(string, ...interface{}) { warnings++ })
		})
		if err != nil {
			if len(recs) > 0 {
				t.Fatalf("%d entries and the error %v", len(recs), err)
			}
			return
		}
		if len(recs) > len(img)/4 {
			t.Fatalf("%d entries, each listed in 4 bytes, in a file of %d", len(recs), len(img))
		}
		if counted := binary.LittleEndian.Uint64(img[152:]); warnings == 0 && uint64(len(recs)) < counted {
			t.Fatalf("%d of %d entries and no warning", len(recs), counted)
		}
		for _, rec := range recs {
			if len(rec.Fields) > maxExtraFields {
				t.Fatalf("%d fields", len(rec.Fields))
			}
		}
	})
}

// FuzzReadData: whatever a data object holds, it gives at most maxDataPayload
// bytes or an error, and a payload that is not compressed comes back as it is.
func FuzzReadData(f *testing.F) {
	const text = "MESSAGE=hello hello hello hello"
	big := strings.Repeat("a", maxDataPayload)
	f.Add(uint8(0), []byte(text))
	f.Add(uint8(objFlagLZ4), lz4Payload(f, text))
	f.Add(uint8(objFlagLZ4), lz4Payload(f, big))
	f.Add(uint8(objFlagLZ4), binary.LittleEndian.AppendUint64(nil, maxDataPayload+1))
	f.Add(uint8(objFlagZSTD), zstdPayload(f, text))
	f.Add(uint8(objFlagZSTD), zstdPayload(f, big))
	f.Add(uint8(objFlagZSTD), zstdPayload(f, big+"a"))
	f.Add(uint8(objFlagXZ), systemdXZ(f, text))
	f.Add(uint8(objFlagXZ), systemdXZ(f, big))
	f.Add(uint8(objFlagXZ), systemdXZ(f, big+"a"))
	f.Add(uint8(objFlagXZ), xzPayload(f, text))
	f.Fuzz(func(t *testing.T, flags uint8, payload []byte) {
		if flags&objFlagXZ != 0 {
			payload = sealedXZ(payload)
		}
		b := newJB(false)
		off := b.addData(payload, flags)
		img := b.finish(0, 0, 0)
		j, err := openJournal(bytes.NewReader(img), int64(len(img)))
		if err != nil {
			t.Fatal(err)
		}
		defer j.close()
		got, err := j.readData(off)
		if err != nil {
			return
		}
		if len(got) > maxDataPayload {
			t.Fatalf("%d bytes", len(got))
		}
		if flags&(objFlagXZ|objFlagLZ4|objFlagZSTD) == 0 && !bytes.Equal(got, payload) {
			t.Fatalf("%q came back as %q", payload, got)
		}
		if again, err := j.readData(off); err != nil || !bytes.Equal(got, again) {
			t.Fatalf("read again: %v, %q for %q", err, again, got)
		}
	})
}

// sealedXZ is an xz payload with the right checksums in its stream and block
// headers, or the decoder would refuse nearly every input at the door.
func sealedXZ(payload []byte) []byte {
	b := bytes.Clone(payload)
	if len(b) < 13 {
		return b
	}
	binary.LittleEndian.PutUint32(b[8:], crc32.ChecksumIEEE(b[6:8]))
	if n := 12 + 4*int(b[12]); n+4 <= len(b) {
		binary.LittleEndian.PutUint32(b[n:], crc32.ChecksumIEEE(b[12:n]))
	}
	return b
}
