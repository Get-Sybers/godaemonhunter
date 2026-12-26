package parsertest

import (
	"encoding/binary"
	"maps"
	"math"
	"slices"
)

// PlistText is how much text the values of a property list of size bytes can
// give when each is written out, as JSON within JSON, at every place it stands.
// gopinfo hands out a value for each byte and a mebibyte more, and of text 32
// times the size and a mebibyte.
func PlistText(size int) int { return 7*(32*size+1<<20) + 40*(size+1<<20) }

// BinaryPlist writes v as a binary property list the way a Mac does: a string
// used twice is stored once. v is made of map[string]any, []any, string,
// []byte, bool, int and float64, 256 values at most.
func BinaryPlist(v any) []byte {
	p := plistWriter{strings: map[string]byte{}}
	p.add(v)
	return BinaryPlistOf(p.objects...)
}

// BinaryPlistOf puts objects into a binary property list just as they are, the
// first on top. A reference to one is its number in a byte.
func BinaryPlistOf(objects ...[]byte) []byte {
	b := []byte("bplist00")
	var table []byte
	for _, o := range objects {
		table = binary.BigEndian.AppendUint32(table, uint32(len(b)))
		b = append(b, o...)
	}
	at := len(b)
	b = append(append(b, table...), 0, 0, 0, 0, 0, 0, 4, 1) // sizes of an offset and of a reference
	for _, n := range []int{len(objects), 0, at} {
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	return b
}

type plistWriter struct {
	objects [][]byte
	strings map[string]byte
}

// add stores v and what it holds, and returns the reference to it.
func (p *plistWriter) add(v any) byte {
	ref := byte(len(p.objects))
	if s, ok := v.(string); ok {
		if ref, ok := p.strings[s]; ok {
			return ref
		}
		p.strings[s] = ref
	}
	p.objects = append(p.objects, nil)
	var o []byte
	switch v := v.(type) {
	case map[string]any:
		keys := slices.Sorted(maps.Keys(v))
		o = marker(0xd0, len(v))
		for _, k := range keys {
			o = append(o, p.add(k))
		}
		for _, k := range keys {
			o = append(o, p.add(v[k]))
		}
	case []any:
		o = marker(0xa0, len(v))
		for _, e := range v {
			o = append(o, p.add(e))
		}
	case string:
		o = append(marker(0x50, len(v)), v...)
	case []byte:
		o = append(marker(0x40, len(v)), v...)
	case bool:
		o = []byte{0x08}
		if v {
			o = []byte{0x09}
		}
	case int:
		o = binary.BigEndian.AppendUint64([]byte{0x13}, uint64(v))
	case float64:
		o = binary.BigEndian.AppendUint64([]byte{0x23}, math.Float64bits(v))
	}
	p.objects[ref] = o
	return ref
}

// marker is the head of a value of n parts.
func marker(kind byte, n int) []byte {
	if n < 15 {
		return []byte{kind | byte(n)}
	}
	return []byte{kind | 15, 0x11, byte(n >> 8), byte(n)}
}
