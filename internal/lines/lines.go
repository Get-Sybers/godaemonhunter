// Package lines reads the lines of configuration files, for the parsers of
// formats in which a backslash carries a line on to the next one.
package lines

import (
	"bufio"
	"io"
	"strings"
)

// maxLine is the longest line read, continued or not: systemd's own limit.
const maxLine = 1 << 20

// Scanner gives the lines of a file without the white space around them.
type Scanner struct {
	sc        *bufio.Scanner
	continued bool
	comment   func(line string) bool
	text      string
	n         int
	err       error
}

// New returns a scanner in which every line stands on its own.
func New(rd io.Reader) *Scanner {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	return &Scanner{sc: sc}
}

// Continued returns a scanner that joins a line ending in a backslash with the
// one after it. comment tells the lines the format ignores, whatever they end
// in and wherever they stand; nil is for a format without such lines.
func Continued(rd io.Reader, comment func(line string) bool) *Scanner {
	s := New(rd)
	s.continued, s.comment = true, comment
	return s
}

// Scan reads the next line. The end of the file also ends a continued one.
func (s *Scanner) Scan() bool {
	var line strings.Builder
	open := false // the last line read asks for another
	for s.err == nil && s.sc.Scan() {
		s.n++
		part := strings.TrimSpace(s.sc.Text())
		if s.comment != nil && s.comment(part) {
			continue
		}
		open = s.continued && endsInBackslash(part)
		if open {
			part = strings.TrimSpace(part[:len(part)-1])
		}
		if line.Len()+len(part) >= maxLine {
			s.err = bufio.ErrTooLong
			return false
		}
		if line.Len() > 0 && part != "" {
			line.WriteByte(' ')
		}
		line.WriteString(part)
		if !open {
			s.text = line.String()
			return true
		}
	}
	s.text = line.String()
	return open && s.Err() == nil
}

// Text is the line Scan read, a continued one with a blank at each joint.
func (s *Scanner) Text() string { return s.text }

// Line is the number of the line Text ends in, from 1.
func (s *Scanner) Line() int { return s.n }

// Err is what stopped the scan, nil at the end of the file.
func (s *Scanner) Err() error {
	if s.err != nil {
		return s.err
	}
	return s.sc.Err()
}

// endsInBackslash tells a backslash at the end of s from an escaped one.
func endsInBackslash(s string) bool {
	return (len(s)-len(strings.TrimRight(s, `\`)))%2 == 1
}
