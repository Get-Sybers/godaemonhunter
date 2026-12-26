package lines

import (
	"bufio"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func scan(s *Scanner) []string {
	var got []string
	for s.Scan() {
		got = append(got, fmt.Sprintf("%d:%s", s.Line(), s.Text()))
	}
	return got
}

func TestScanner(t *testing.T) {
	hash := func(line string) bool { return strings.HasPrefix(line, "#") }
	cases := map[string]struct {
		s    *Scanner
		want []string
	}{
		"lines on their own":             {New(strings.NewReader(" a \\\r\n\n#b\n")), []string{`1:a \`, "2:", "3:#b"}},
		"a continued line":               {Continued(strings.NewReader("a \\\n\t b\\ \nc\nd"), nil), []string{"3:a b c", "4:d"}},
		"continued to the end":           {Continued(strings.NewReader("a \\\nb \\"), nil), []string{"2:a b"}},
		"continued to nothing":           {Continued(strings.NewReader("a\\\n"), nil), []string{"1:a"}},
		"an empty line ends one":         {Continued(strings.NewReader("a\\\n\nb"), nil), []string{"2:a", "3:b"}},
		"an escaped backslash":           {Continued(strings.NewReader("a\\\\\nb\\\\\\\nc"), nil), []string{`1:a\\`, `3:b\\ c`}},
		"a comment is not continued":     {Continued(strings.NewReader("# x \\\na\n"), hash), []string{"2:a"}},
		"a comment in a continued line":  {Continued(strings.NewReader("a \\\n# x\nb\n"), hash), []string{"3:a b"}},
		"a comment behind the last line": {Continued(strings.NewReader("a \\\n# x\n"), hash), []string{"2:a"}},
		"no comments in the format":      {Continued(strings.NewReader("# x \\\na\n"), nil), []string{"2:# x a"}},
		"nothing":                        {Continued(strings.NewReader(""), hash), nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := scan(c.s); !slices.Equal(got, c.want) || c.s.Err() != nil {
				t.Errorf("got %q, %v, want %q", got, c.s.Err(), c.want)
			}
		})
	}
}

// TestScannerEnds: a line has a longest length, in one piece or continued, and
// reaching it takes no longer than reading the file.
func TestScannerEnds(t *testing.T) {
	for name, text := range map[string]string{
		"one line":  "a\n" + strings.Repeat("b", maxLine+1) + "\nc\n",
		"continued": "a\n" + strings.Repeat("b\\\n", maxLine) + "\nc\n",
	} {
		t.Run(name, func(t *testing.T) {
			s := Continued(strings.NewReader(text), nil)
			if got := scan(s); !slices.Equal(got, []string{"1:a"}) || !errors.Is(s.Err(), bufio.ErrTooLong) {
				t.Errorf("got %d lines, %v", len(got), s.Err())
			}
			if s.Scan() {
				t.Error("the scan went on behind its error")
			}
		})
	}
}
