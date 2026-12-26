package proplist

import (
	"bytes"
	"testing"

	"github.com/Get-Sybers/gopinfo/plist"

	"github.com/Get-Sybers/godaemonhunter/internal/parsertest"
)

// FuzzRead: whatever the bytes, a property list gives a dictionary or an error,
// and its values written out stay in proportion to the file. gopinfo sees to
// that; the parsers rely on it.
func FuzzRead(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>a</string>` +
		`<key>n</key><integer>3</integer><key>r</key><real>1.5</real><key>d</key><date>2024-03-01T12:00:00Z</date>` +
		`<key>b</key><data>AQID</data><key>t</key><true/><key>l</key><array><string>x</string><dict/></array></dict></plist>`))
	f.Add(parsertest.BinaryPlist(map[string]any{
		"Label": "a", "n": 3, "r": 1.5, "b": []byte{1, 2, 3}, "t": true, "f": false,
		"l": []any{"a", "a", map[string]any{"Label": "a string of more than fourteen bytes"}},
	}))
	f.Add(shared(2, 20))
	f.Add(shared(5, 200)) // 150 MB in 400 bytes
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Read(bytes.NewReader(b))
		if (d == nil) == (err == nil) {
			t.Fatalf("%v and the error %v", d, err)
		}
		written := 0
		for k, v := range d {
			written += len(k) + len(plist.Render(v))
		}
		if written > parsertest.PlistText(len(b)) {
			t.Fatalf("%d bytes of values from a file of %d", written, len(b))
		}
	})
}

// shared is a small binary property list that refers to one string of size
// bytes from 15^levels places.
func shared(levels, size int) []byte {
	objects := [][]byte{{0xd1, 1, 2}, []byte("\x51k")}
	for i := range levels {
		objects = append(objects, append([]byte{0xaf, 0x10, 15}, bytes.Repeat([]byte{byte(3 + i)}, 15)...))
	}
	text := append([]byte{0x5f, 0x11, byte(size >> 8), byte(size)}, bytes.Repeat([]byte("a"), size)...)
	return parsertest.BinaryPlistOf(append(objects, text)...)
}
