// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"bytes"
	"encoding/json"
	"strings"
)

// StripANSI is s without its terminal escape sequences: CSI (colour,
// cursor), OSC (titles, hyperlinks), the other ECMA-48 strings, and short
// escapes. It reads s once and never backtracks, so it stays linear on any
// input. It drops only ASCII bytes, or a whole string up to its ASCII
// terminator, so the UTF-8 around a sequence stays whole. Every ESC byte
// goes, even one that starts nothing.
func StripANSI(s string) string {
	i := strings.IndexByte(s, 0x1b)
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i >= 0 {
		b.WriteString(s[:i])
		s = skipEscape(s[i+1:])
		i = strings.IndexByte(s, 0x1b)
	}
	b.WriteString(s)
	return b.String()
}

// maxString is the longest OSC, DCS, SOS, PM or APC string taken as one.
// An OSC 8 link's URL fits; a longer one is kept as text.
const maxString = 4096

// skipEscape is s past the escape sequence whose ESC came just before it.
// A sequence cut short ends where it stops matching, so the byte that
// broke it is kept: a malformed escape can't swallow the text after it.
func skipEscape(s string) string {
	if s == "" {
		return s
	}
	switch c := s[0]; {
	case c == '[': // CSI: parameters, intermediates, a final byte
		j := 1
		for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
			j++
		}
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
			j++
		}
		return s[j:]
	case c == ']' || c == 'P' || c == 'X' || c == '^' || c == '_': // OSC, DCS, SOS, PM, APC: a string to BEL or ST
		// Only BEL or ST (ESC \) ends a string. Another ESC, the end of
		// the line or maxString bytes without one means it's broken: only
		// its ESC goes, and the text after it stays, so a stray ESC can't
		// eat the output up to the next colour code.
		for j := 1; j < len(s) && j <= maxString; j++ {
			switch s[j] {
			case 0x07:
				return s[j+1:]
			case 0x1b:
				if j+1 < len(s) && s[j+1] == '\\' {
					return s[j+2:]
				}
				return s
			}
		}
		return s
	case c >= 0x20 && c <= 0x2f: // intermediates, then a final byte, as in ESC ( B
		j := 1
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
			j++
		}
		return s[j:]
	case c >= 0x30 && c <= 0x7e: // a two-byte escape, such as ESC 7
		return s[1:]
	}
	return s // a lone ESC
}

// stripLine is a run's line without terminal escapes in its text. A JSON
// line, where an ESC is written \u001b, has each string stripped and is
// encoded again; any other line is stripped as it is.
func stripLine(line []byte) []byte {
	if bytes.IndexByte(line, 0x1b) < 0 && !bytes.Contains(line, []byte(`\u001b`)) && !bytes.Contains(line, []byte(`\u001B`)) {
		return line
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber() // numbers keep their digits
	var v any
	if err := d.Decode(&v); err != nil || d.More() {
		return []byte(StripANSI(string(line)))
	}
	out, err := json.Marshal(stripJSON(v))
	if err != nil {
		return []byte(StripANSI(string(line)))
	}
	return out
}

func stripJSON(v any) any {
	switch t := v.(type) {
	case string:
		return StripANSI(t)
	case []any:
		for i := range t {
			t[i] = stripJSON(t[i])
		}
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[StripANSI(k)] = stripJSON(x)
		}
		return m
	}
	return v
}
