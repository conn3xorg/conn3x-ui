// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import "strings"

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
		for j := 1; j < len(s); j++ {
			switch s[j] {
			case 0x07:
				return s[j+1:]
			case 0x1b:
				// ST (ESC \) or any new escape ends the string; the
				// caller strips that escape next.
				return s[j:]
			}
		}
		// Unterminated, and with no ESC left: keep the rest as text rather
		// than hide it, so one stray byte can't blank a line.
		return s[1:]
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
