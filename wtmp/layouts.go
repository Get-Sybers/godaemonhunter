package wtmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
)

// layout is how glibc on one kind of host lays out its login records. Where
// programs of 32 bits run beside those of 64, a session and a time have 4 bytes,
// so that both can use the files: on x86, POWER, RISC-V and others. On 64-bit
// ARM they have 8, and a record is longer (utmp-size.h in glibc's source).
type layout struct {
	word          int // bytes of a session and of each part of a time
	utmp, lastlog int // bytes of a record
}

var layouts = [...]layout{{word: 4, utmp: 384, lastlog: 292}, {word: 8, utmp: 400, lastlog: 296}}

// number reads a session or a part of a time.
func (l layout) number(b []byte) int64 {
	if l.word == 8 {
		return int64(binary.LittleEndian.Uint64(b))
	}
	return int64(int32(binary.LittleEndian.Uint32(b)))
}

// login is the time in a utmp record, which stands behind the session.
func (l layout) login(b []byte) (sec, usec int64) {
	return l.number(b[336+l.word:]), l.number(b[336+2*l.word:])
}

// last takes a lastlog slot apart.
func (l layout) last(b []byte) (sec int64, line, host []byte) {
	return l.number(b), b[l.word:][:32], b[l.word+32:][:256]
}

// kind is a kind of login file: how long its records are, and whether one that
// is not all zeros makes sense in a layout. In the wrong one the parts of a time
// are not where they are looked for, and from the second record on nothing is.
type kind struct {
	size  func(l layout) int
	sense func(l layout, b []byte) bool
}

var utmpFile = kind{
	size: func(l layout) int { return l.utmp },
	sense: func(l layout, b []byte) bool {
		ut := int16(binary.LittleEndian.Uint16(b))
		sec, usec := l.login(b)
		return ut >= utEmpty && ut <= utAccounting && (ut != utEmpty || sec != 0) && seconds(sec) && microseconds(usec)
	},
}

var lastlogFile = kind{
	size: func(l layout) int { return l.lastlog },
	sense: func(l layout, b []byte) bool {
		sec, line, host := l.last(b)
		return seconds(sec) && padded(line) && padded(host) && !bytes.ContainsFunc(line, unprintable)
	},
}

// seconds tells a time a host can write: from 1970 to 2106 in either layout.
func seconds(n int64) bool { return n >= 0 && n < 1<<32 }

func microseconds(n int64) bool { return n >= 0 && n < 1e6 }

// padded tells a text with nothing but zeros behind its end.
func padded(b []byte) bool {
	_, rest, _ := bytes.Cut(b, []byte{0})
	return len(bytes.Trim(rest, "\x00")) == 0
}

// unprintable tells what is in no terminal's name: ASCII without control
// characters, and the zeros behind it.
func unprintable(r rune) bool { return r != 0 && r < ' ' || r > '~' }

// piece is a part of a file. It starts where a record does in either layout.
type piece struct {
	at int64
	b  []byte
}

// records are those in p that are not all zeros, with their number in the file.
func (k kind) records(l layout, p piece) iter.Seq2[int64, []byte] {
	size := k.size(l)
	zeros := make([]byte, size)
	return func(yield func(int64, []byte) bool) {
		for n, b := p.at/int64(size), p.b; len(b) >= size; n, b = n+1, b[size:] {
			if !bytes.Equal(b[:size], zeros) && !yield(n, b[:size]) {
				return
			}
		}
	}
}

// loginFile is a login file on its way through eachRecord.
type loginFile struct {
	kind
	take func(l layout, n int64, b []byte) (bool, error)

	layout                      // word is 0 while it is not known
	held      []piece           // what was read until then
	score     [len(layouts)]int // records that make sense less those that do not
	good, bad int               // records that do in the layout found, and that do not
	skipped   int               // records take had no use for
	odd       int               // records it took that make no sense all the same
}

const (
	margin  = 8  // what one layout has to be ahead of the other by
	maxHeld = 32 // the pieces to hold until one is
)

// add reads the next piece, or holds it while the layout is not known.
func (f *loginFile) add(p piece) error {
	if f.word != 0 {
		return f.read(p)
	}
	f.held = append(f.held, piece{p.at, bytes.Clone(p.b)})
	for i, l := range layouts {
		for _, b := range f.records(l, p) {
			if f.sense(l, b) {
				f.score[i]++
			} else {
				f.score[i]--
			}
		}
	}
	if ahead := f.score[0] - f.score[1]; ahead >= margin || -ahead >= margin || len(f.held) == maxHeld {
		return f.settle(-1)
	}
	return nil
}

// settle takes the layout in which more makes sense, or else the one of which
// the file holds a whole number of records, and reads what was held.
func (f *loginFile) settle(length int64) error {
	whole := func(l layout) bool { return length%int64(f.size(l)) == 0 }
	first, second := layouts[0], layouts[1]
	f.layout = first
	if f.score[1] > f.score[0] || f.score[1] == f.score[0] && whole(second) && !whole(first) {
		f.layout = second
	}
	for _, p := range f.held {
		if err := f.read(p); err != nil {
			return err
		}
	}
	f.held = nil
	return f.misfit()
}

func (f *loginFile) read(p piece) error {
	for n, b := range f.records(f.layout, p) {
		sense := f.sense(f.layout, b)
		if sense {
			f.good++
		} else {
			f.bad++
		}
		taken, err := f.take(f.layout, n, b)
		switch {
		case err != nil:
			return err
		case !taken:
			f.skipped++
		case !sense:
			f.odd++
		}
	}
	return nil
}

// misfit is the error for a file that is in neither layout.
func (f *loginFile) misfit() error {
	if f.bad > 0 && (f.good == 0 || f.bad > f.good+margin) {
		return fmt.Errorf("not login records of glibc: %d of %d make no sense, read in the better of its two layouts", f.bad, f.good+f.bad)
	}
	return nil
}

// eachRecord hands take the records of the login file r that are not all zeros,
// with their number in the file, in the layout the file turns out to have. take
// returns false for a record it has no use for. When most make no sense in
// either layout that is an error; what else is damaged, a warning tells.
func eachRecord(r io.Reader, k kind, warnf func(string, ...interface{}), take func(l layout, n int64, b []byte) (bool, error)) error {
	f := loginFile{kind: k, take: take}
	b := make([]byte, k.size(layouts[0])*k.size(layouts[1]))
	zeros := make([]byte, len(b))
	length, cut := int64(0), false
	for more := true; more; {
		n, err := fill(r, b)
		if more = err == nil; !more && !errors.Is(err, io.EOF) {
			if cut = errors.Is(err, io.ErrUnexpectedEOF); !cut { // of a compressed file
				return err
			}
		}
		if !bytes.Equal(b[:n], zeros[:n]) { // the table of users is mostly holes
			if err := f.add(piece{length, b[:n]}); err != nil {
				return err
			}
		}
		length += int64(n)
	}
	if f.word == 0 {
		if err := f.settle(length); err != nil {
			return err
		}
	}
	size := int64(k.size(f.layout))
	if length > 0 && length < size {
		return fmt.Errorf("%d bytes are less than a login record", length)
	}
	if err := f.misfit(); err != nil {
		return err
	}
	if cut || length%size != 0 {
		warnf("the file is cut short; an incomplete record at its end is ignored")
	}
	if f.skipped > 0 {
		warnf("%d records that are no login skipped", f.skipped)
	}
	if f.odd > 0 {
		warnf("%d records look damaged", f.odd)
	}
	return nil
}

// fill reads until b is full or r at its end. The error is that of r, unlike
// io.ReadFull's: a cut compressed file has its own.
func fill(r io.Reader, b []byte) (n int, err error) {
	for n < len(b) && err == nil {
		var m int
		m, err = r.Read(b[n:])
		n += m
	}
	return n, err
}
