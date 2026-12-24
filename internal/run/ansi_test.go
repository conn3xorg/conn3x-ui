// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package run

import (
	"context"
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
		{"\x1b]8;;http://x", "8;;http://x"},
		{"\x1b]0;t\x1b[1mx", "x"},
		{"\x1b\x01x", "\x01x"},
		{"\x1b\xffx", "\xffx"},
	} {
		if got := StripANSI(tc.in); got != tc.want {
			t.Errorf("StripANSI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Whatever the bytes, no ESC is left, nothing is added, and valid UTF-8
// stays valid.
func TestStripANSIAnyInput(t *testing.T) {
	alphabet := []string{"\x1b", "[", "]", "\\", "\x07", "(", "P", "8", ";", "m", "a", " ", "é", "│", "\xff", "\x9b"}
	rng := rand.New(rand.NewSource(1))
	for range 20000 {
		var b strings.Builder
		for range rng.Intn(64) {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		in := b.String()
		got := StripANSI(in)
		if strings.IndexByte(got, 0x1b) >= 0 || len(got) > len(in) || (utf8.ValidString(in) && !utf8.ValidString(got)) {
			t.Fatalf("StripANSI(%q) = %q", in, got)
		}
	}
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
