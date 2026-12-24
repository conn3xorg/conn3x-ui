// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

func TestStripANSI(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain │ text", "plain │ text"},
		{"\x1b[31m│\x1b[0m \x1b[0m\x1b[1m\x1b[31mError: x", "│ Error: x"},
		{"\x1b[38;5;196mred\x1b[0m", "red"},
		{"\x1b[?25lhidden cursor", "hidden cursor"},
		{"日\x1b[1m本\x1b[0m語", "日本語"},
		// OSC 8 hyperlinks, ended by ST or BEL: the link text stays, the URL goes.
		{"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\", "link"},
		{"\x1b]8;;https://example.com\x07link\x1b]8;;\x07", "link"},
		{"\x1b]0;title\x07x", "x"},
		{"\x1bPq#0\x1b\\x", "x"},
		{"\x1b(Bx", "x"},
		{"\x1b7x", "x"},
		{"\x1b\x1b[0mx", "x"},
		// Malformed and unterminated: the ESC goes, the text after it stays.
		{"a\x1b", "a"},
		{"a\x1b[31", "a"},
		{"\x1b[31é", "é"},
		{"\x1b[31\nb", "\nb"},
		{"\x1b[1;\x1b[2mx", "x"},
		{"\x1b]8;;http://x", "]8;;http://x"},
		{"\x1b]0;t\x1b[1mx", "]0;tx"},
		// A broken string keeps its text up to the next escape.
		{"token is \x1bPassword=hunter2 and more \x1b[0m tail", "token is Password=hunter2 and more  tail"},
		{"before \x1b]0;title never closed: step web1 FAILED \x1b[0m after", "before ]0;title never closed: step web1 FAILED  after"},
		// A string past maxString is text; one within it goes.
		{"\x1b]" + strings.Repeat("a", maxString) + "\x07after", "]" + strings.Repeat("a", maxString) + "\x07after"},
		{"\x1b]" + strings.Repeat("a", maxString-1) + "\x07after", "after"},
		{"\x1b\x01x", "\x01x"},
		{"\x1b\xffx", "\xffx"},
	} {
		if got := StripANSI(tc.in); got != tc.want {
			t.Errorf("StripANSI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// checkStrip fails unless StripANSI(in) holds no ESC, only drops bytes
// from in, keeps valid UTF-8 valid, and leaves text without ESC alone.
func checkStrip(t *testing.T, in string) {
	t.Helper()
	got := StripANSI(in)
	j := 0
	for i := 0; i < len(in) && j < len(got); i++ {
		if in[i] == got[j] {
			j++
		}
	}
	if strings.IndexByte(got, 0x1b) >= 0 || j != len(got) || (utf8.ValidString(in) && !utf8.ValidString(got)) ||
		(strings.IndexByte(in, 0x1b) < 0 && got != in) {
		t.Fatalf("StripANSI(%q) = %q", in, got)
	}
}

func FuzzStripANSI(f *testing.F) {
	for _, s := range []string{"", "plain", "\x1b[31mred\x1b[0m", "\x1b]8;;https://e\x07link\x1b]8;;\x1b\\", "\x1bPq\x1b\\x", "token \x1bPassword=x \x1b[0m", "\x1b\x1b[\x1b]", "a\x1b", "\xff\x1b[\xfe", "é\x1b[1m☃"} {
		f.Add(s)
	}
	f.Fuzz(checkStrip)
}

// Random input from the bytes that matter holds to checkStrip.
func TestStripANSIAnyInput(t *testing.T) {
	alphabet := []string{"\x1b", "[", "]", "\\", "\x07", "(", "P", "8", ";", "m", "a", " ", "é", "│", "\xff", "\x9b"}
	rng := rand.New(rand.NewSource(1))
	for range 20000 {
		var b strings.Builder
		for range rng.Intn(64) {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		checkStrip(t, b.String())
	}
}

func TestStripLine(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`{"@message":"plain","n":1}`, `{"@message":"plain","n":1}`},
		// Strings and keys stripped; order, numbers and nesting kept.
		{`{"@message":"sec\u001b[1mret","n":12345678901234567890,"e":1e400,"d":{"x":["\u001B[0mok",true,null]}}`, `{"@message":"secret","n":12345678901234567890,"e":1e400,"d":{"x":["ok",true,null]}}`},
		{`{"m":"\u001B[1mx"}`, `{"m":"x"}`},
		{`{"k\u001b[1m":"v"}`, `{"k":"v"}`},
		// Duplicates, case variants included, stay in their order.
		{`{"@message":"lower\u001b[m","@MESSAGE":"upper","@message":"again"}`, `{"@message":"lower","@MESSAGE":"upper","@message":"again"}`},
		// Keys that stripping would merge keep their escapes; values don't.
		{`{"k\u001b[m":"a\u001b[mb","K":"c"}`, `{"k\u001b[m":"ab","K":"c"}`},
		{`{"a\u001b[m":1,"A\u001b[m":2}`, `{"a":1,"A":2}`},
		// Not exactly one JSON value: text, and \u001b in text is no ESC.
		{`{"@message":"x\u001b[m"} }`, `{"@message":"x\u001b[m"} }`},
		{`{"@message":"x\u001b[m"} x`, `{"@message":"x\u001b[m"} x`},
		{`{"@message":"a\u001b[m"} {"@message":"b"}`, `{"@message":"a\u001b[m"} {"@message":"b"}`},
		{"\x1b[1mpanic\x1b[0m", "panic"},
		// JSON after a text pass: both kinds of escape go.
		{"{\"@message\":\"s\\u001b[1mx\"}\x1b", `{"@message":"sx"}`},
		{"{\"@message\":\"s\\u001b[1mx \x1b[0my\"}", `{"@message":"sx y"}`},
	} {
		if got := string(stripLine([]byte(tc.in))); got != tc.want {
			t.Errorf("stripLine(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

// A token split by an escape in a JSON line is masked, even when the line
// also holds a raw ESC and so isn't JSON until a text pass.
func TestStripLineThenMask(t *testing.T) {
	h := hider([]store.Secret{{Name: "T", Value: []byte("s3cr3t-token-value")}})
	for _, in := range []string{
		"{\"@message\":\"token is s3cr3t-\\u001b[1mtoken-value here\",\"type\":\"apply_progress\"}\x1b",
		"{\"@message\":\"token is s3cr3t-\\u001b[1mtoken-value here\",\"type\":\"apply_progress\"}",
	} {
		stored := h.Replace(string(stripLine([]byte(in))))
		var ev struct {
			Message string `json:"@message"`
		}
		if err := json.Unmarshal([]byte(stored), &ev); err != nil || ev.Message != "token is <hidden> here" {
			t.Errorf("%q stored as %s (%v)", in, stored, err)
		}
	}
}

// Whatever the line: no ESC byte is left, a line with no escape is kept,
// a second pass changes nothing, valid JSON stays valid, and no string
// value in it holds an ESC.
func FuzzStripLine(f *testing.F) {
	for _, s := range []string{`{"@message":"\u001b[1mx"}`, `{"a":[1,"\u001B]8;;u\u0007t"],"n":1e400}`, "raw \x1b[m", `"\u001b"`, `{"k\u001b":"v"} x`, `[`, `{"a":"\\u001b"}`, ``, "{\"m\":\"\\u001b[1m\"}\x1b", `{"k\u001b[m":1,"k":2}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := stripLine([]byte(in))
		if bytes.IndexByte(out, 0x1b) >= 0 {
			t.Fatalf("ESC byte: %q -> %q", in, out)
		}
		if !strings.Contains(in, "\x1b") && !strings.Contains(in, `\u001b`) && !strings.Contains(in, `\u001B`) && string(out) != in {
			t.Fatalf("a line with no escape changed: %q -> %q", in, out)
		}
		if again := stripLine(out); !bytes.Equal(again, out) {
			t.Fatalf("not settled: %q -> %q -> %q", in, out, again)
		}
		if json.Valid([]byte(in)) && !json.Valid(out) {
			t.Fatalf("valid JSON became invalid: %q -> %q", in, out)
		}
		var v any
		if json.Unmarshal(out, &v) == nil {
			var walk func(any)
			walk = func(x any) {
				switch x := x.(type) {
				case string:
					if strings.IndexByte(x, 0x1b) >= 0 {
						t.Fatalf("a value holds ESC: %q -> %q", in, out)
					}
				case []any:
					for _, y := range x {
						walk(y)
					}
				case map[string]any:
					for _, y := range x {
						walk(y)
					}
				}
			}
			walk(v)
		}
	})
}

// Long lines built to make a backtracking matcher blow up take one pass.
func TestStripANSILinear(t *testing.T) {
	const n = 1 << 22
	for name, in := range map[string]string{
		"open CSIs":         strings.Repeat("\x1b[", n/2),
		"CSI parameters":    "\x1b[" + strings.Repeat("1;", n/2),
		"open OSCs":         strings.Repeat("\x1b]8;;", n/5),
		"unterminated OSC":  "\x1b]" + strings.Repeat("a", n),
		"OSC ESCs, no ST":   "\x1b]" + strings.Repeat("\x1bx", n/2),
		"lone ESCs":         strings.Repeat("\x1b", n),
		"colour every byte": strings.Repeat("\x1b[1mé", n/6),
	} {
		start := time.Now()
		got := StripANSI(in)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v for %d bytes", name, d, len(in))
		}
		if strings.IndexByte(got, 0x1b) >= 0 {
			t.Errorf("%s: an ESC is left", name)
		}
	}
}

// A run's stored lines hold no escape: every conn3x command gets
// -no-color, and stderr loses what a provider writes anyway.
func TestRunOutputHasNoEscapes(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := st.CreateProject(ctx, store.Project{Name: "web", GitURL: testGitRepo(t), GitRef: "main", Path: ".", Conn3xPath: exe, Env: "CONN3X_FAKE=color"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Project(ctx, pid)
	if err != nil {
		t.Fatal(err)
	}
	r := mustNew(t, ctx, st, t.TempDir())
	r.Log = log.New(io.Discard, "", 0)
	t.Cleanup(r.Wait)
	uid, err := st.CreateUser(ctx, "alice", "password123")
	if err != nil {
		t.Fatal(err)
	}

	planID, err := r.StartPlan(ctx, p, uid, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	r.Wait()
	plan, err := st.Run(ctx, planID)
	if err != nil {
		t.Fatal(err)
	}
	applyID, err := r.StartApply(ctx, plan, p, uid)
	if err != nil {
		t.Fatal(err)
	}
	r.Wait()
	driftID, err := r.StartDrift(ctx, p, uid)
	if err != nil {
		t.Fatal(err)
	}
	r.Wait()

	for id, cmds := range map[int64][]string{planID: {"init", "plan"}, applyID: {"init", "apply"}, driftID: {"init", "plan"}} {
		out := runLog(t, st, id)
		if strings.IndexByte(out, 0x1b) >= 0 || strings.Contains(out, `\u001b`) || strings.Contains(out, "coloured") {
			t.Errorf("run %d holds an escape or colour:\n%q", id, out)
		}
		wants := []string{"stderr: │ Error: x"}
		for _, c := range cmds {
			wants = append(wants, "stderr: "+c+" plain")
		}
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("run %d lacks %q:\n%s", id, want, out)
			}
		}
	}
}
