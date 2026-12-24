// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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

// stripLine is a run's line without terminal escapes in its text, so a
// mask sees a secret a colour code split. A JSON line, where an ESC is
// written \u001b, has each string stripped and is encoded again; any
// other line is stripped as it is. A line can need both, as JSON with a
// raw ESC does, so it's stripped until it stops changing: a text pass
// leaves no raw ESC and a JSON pass no escape, so three passes settle it.
func stripLine(line []byte) []byte {
	for range 4 {
		next := stripLineOnce(line)
		if bytes.Equal(next, line) {
			break
		}
		line = next
	}
	return line
}

func stripLineOnce(line []byte) []byte {
	if bytes.IndexByte(line, 0x1b) < 0 && !bytes.Contains(line, []byte(`\u001b`)) && !bytes.Contains(line, []byte(`\u001B`)) {
		return line
	}
	out, collided, err := stripJSON(line, true)
	if err == nil && collided {
		// Stripped keys would merge two of them, so keep the keys as
		// they are; the values, which a mask reads, are still stripped.
		out, _, err = stripJSON(line, false)
	}
	if err != nil {
		return []byte(StripANSI(string(line)))
	}
	return out
}

// stripJSON encodes the one JSON value in line again, token by token, so
// the keys keep their order and duplicates and the numbers their digits,
// with its strings stripped, and its keys too when keys is set. collided
// says two keys of an object would be the same, ignoring case, only once
// stripped. It fails on anything but exactly one value and white space.
func stripJSON(line []byte, keys bool) (out []byte, collided bool, err error) {
	type frame struct {
		obj, wantKey bool
		n            int
		seen         map[string]string // folded stripped key: folded original
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	var b bytes.Buffer
	var stack []*frame
	started := false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if c, ok := tok.(json.Delim); ok && (c == '}' || c == ']') {
			b.WriteByte(byte(c))
			stack = stack[:len(stack)-1]
			continue
		}
		if len(stack) == 0 {
			if started {
				return nil, false, errors.New("more than one JSON value")
			}
			started = true
		} else if top := stack[len(stack)-1]; top.obj && top.wantKey {
			k, _ := tok.(string)
			if top.n > 0 {
				b.WriteByte(',')
			}
			sk := k
			if keys {
				sk = StripANSI(k)
			}
			fk, fo := strings.ToLower(sk), strings.ToLower(k)
			if prev, ok := top.seen[fk]; ok && prev != fo {
				collided = true
			}
			top.seen[fk] = fo
			enc, _ := json.Marshal(sk)
			b.Write(enc)
			b.WriteByte(':')
			top.wantKey = false
			continue
		} else {
			if !top.obj && top.n > 0 {
				b.WriteByte(',')
			}
			top.wantKey, top.n = top.obj, top.n+1
		}
		switch t := tok.(type) {
		case json.Delim:
			b.WriteByte(byte(t))
			stack = append(stack, &frame{obj: t == '{', wantKey: t == '{', seen: map[string]string{}})
		case json.Number:
			b.WriteString(string(t))
		case string:
			enc, _ := json.Marshal(StripANSI(t))
			b.Write(enc)
		default: // bool or null
			enc, _ := json.Marshal(t)
			b.Write(enc)
		}
	}
	return b.Bytes(), collided, nil
}
