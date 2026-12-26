// Package proplist reads the property lists of the evidence for the macOS
// parsers. Each of theirs is a dictionary; anything else is an error.
package proplist

import (
	"errors"
	"io"

	"github.com/Get-Sybers/gopinfo/plist"
)

// Read reads a property list, XML or binary, and returns its dictionary.
func Read(rd io.Reader) (map[string]any, error) {
	b, err := io.ReadAll(io.LimitReader(rd, plist.MaxSize+1))
	if err != nil {
		return nil, err
	}
	return Decode(b)
}

// Decode is Read for a property list in memory.
func Decode(b []byte) (map[string]any, error) {
	v, err := plist.Decode(b)
	if err != nil {
		return nil, err
	}
	d := plist.Dict(v)
	if d == nil {
		return nil, errors.New("not a dictionary property list")
	}
	return d, nil
}
