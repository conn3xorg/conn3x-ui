// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// A port that's taken fails start at once, with the listener's error,
// after the schedule it started has stopped.
func TestServePortTaken(t *testing.T) {
	t.Setenv(keyEnv, "")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	data := t.TempDir()
	done := make(chan error, 1)
	go func() {
		done <- serve(l.Addr().String(), data, filepath.Join(data, "ui.db"), keySource{}, "", oidcConfig{}, githubConfig{}, nil, time.Hour, false, false)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "bind") {
			t.Errorf("serve on a taken port: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve on a taken port didn't return")
	}
}

func TestRotateKeyCommand(t *testing.T) {
	data, keys := t.TempDir(), t.TempDir()
	keyFile := func(name string) (keySource, string) {
		k := make([]byte, 32)
		rand.Read(k)
		b64 := base64.StdEncoding.EncodeToString(k)
		path := filepath.Join(keys, name)
		os.WriteFile(path, []byte(b64+"\n"), 0o600)
		return keySource{file: path}, b64
	}
	oldFile, oldB64 := keyFile("old")
	newFile, newB64 := keyFile("new")
	wrongFile, _ := keyFile("wrong")
	if err := rotateKey(filepath.Join(data, "conn3x-ui.db"), oldFile, newFile); err == nil {
		t.Error("rotated a database that isn't there")
	}
	if _, err := os.Stat(filepath.Join(data, "conn3x-ui.db")); err == nil {
		t.Error("rotate-key made a database")
	}

	st, _ := store.Open(filepath.Join(data, "conn3x-ui.db"))
	key, _ := loadKey(oldFile, keyEnv)
	st.SetKey(key)
	ctx := context.Background()
	pid, _ := st.CreateProject(ctx, store.Project{Name: "p"})
	st.SetCredential(ctx, pid, "TOKEN", store.CredEnv, []byte("tok-Very$ecret"))
	st.Close()

	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	err := rotateKey(filepath.Join(data, "conn3x-ui.db"), wrongFile, newFile)
	if err == nil {
		t.Error("rotated with the wrong old key")
	}
	if err := rotateKey(filepath.Join(data, "conn3x-ui.db"), oldFile, newFile); err != nil {
		t.Fatal(err)
	}
	if err := rotateKey(filepath.Join(data, "conn3x-ui.db"), oldFile, newFile); err == nil {
		t.Error("the old key still rotates")
	}
	out := logged.String() + err.Error()
	if !strings.Contains(out, "re-sealed 1 credentials") {
		t.Errorf("log: %s", out)
	}
	for _, secret := range []string{oldB64, newB64, "tok-Very"} {
		if strings.Contains(out, secret) {
			t.Errorf("a key or value in the log: %s", out)
		}
	}
}

func TestKeyCommand(t *testing.T) {
	k := make([]byte, 32)
	rand.Read(k)
	b64 := base64.StdEncoding.EncodeToString(k)
	t.Setenv(newKeyEnv, "not-for-the-command")
	got, err := loadKey(keySource{command: "echo " + b64}, keyEnv)
	if err != nil || !bytes.Equal(got, k) {
		t.Fatalf("got %x, %v", got, err)
	}
	if _, err := loadKey(keySource{file: "f", command: "echo " + b64}, keyEnv); err == nil {
		t.Error("took a file and a command both")
	}
	if _, err := loadKey(keySource{command: "exit 3"}, keyEnv); err == nil || !strings.Contains(err.Error(), "key command failed") {
		t.Errorf("failing command: %v", err)
	}
	if runtime.GOOS != "windows" {
		t.Setenv(oidcSecretEnv, "not-for-the-command")
		out, _ := keyCommandOutput("echo \"[$" + newKeyEnv + "$" + oidcSecretEnv + "]\"")
		if string(out) != "[]\n" {
			t.Errorf("the command saw a CONN3X_UI_ secret: %q", out)
		}

		// A pipeline whose first command hangs, as a KMS call on a dead
		// network would, still ends at the timeout.
		was := keyCommandTimeout
		keyCommandTimeout = time.Second
		defer func() { keyCommandTimeout = was }()
		start := time.Now()
		if _, err := keyCommandOutput("sleep 60 | cat"); err == nil {
			t.Error("a hung command succeeded")
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("a hung pipeline held for %s", d)
		}
	}
}

// GitHub teams are named by ID: a slug in a flag is refused at startup,
// since any member can create a team with a free slug.
func TestSetupGitHubRefusesTeamSlugs(t *testing.T) {
	t.Setenv(githubSecretEnv, "s")
	base := githubConfig{clientID: "c", redirectURL: "https://ui/cb", org: "acme", url: "https://github.com"}
	admin := base
	admin.adminTeam = "platform"
	role := base
	role.roles = roleFlags{{Group: "ops", Project: "web", Role: "planner"}}
	for name, gc := range map[string]githubConfig{"-github-admin-team": admin, "-github-role": role} {
		if _, err := setupGitHub(gc); err == nil || !strings.Contains(err.Error(), "numeric ID") {
			t.Errorf("%s with a slug: %v", name, err)
		}
	}
	ok := base
	ok.adminTeam = "4185301"
	ok.roles = roleFlags{{Group: "4185302", Project: "web", Role: "planner"}}
	t.Setenv(githubSecretEnv, "s")
	if _, err := setupGitHub(ok); err != nil {
		t.Errorf("team IDs: %v", err)
	}
	padded := base
	padded.adminTeam = "00123"
	padded.roles = roleFlags{{Group: "0456", Project: "web", Role: "planner"}}
	t.Setenv(githubSecretEnv, "s")
	if g, err := setupGitHub(padded); err != nil || g.AdminTeam != "123" || g.TeamRoles[0].Group != "456" {
		t.Errorf("leading zeros: %+v, %v", g, err)
	}
}

// The PostgreSQL URL comes from a flag only without a password, else from
// a file or the environment, which no run inherits, and no error quotes it.
func TestDatabaseSource(t *testing.T) {
	const secret = "s3cret-pw"
	file := filepath.Join(t.TempDir(), "db")
	os.WriteFile(file, []byte("postgres://ui:"+secret+"@db.example/ui\n"), 0o600)
	t.Setenv(databaseEnv, "postgres://ui:"+secret+"@env.example/ui")
	if got, err := (databaseSource{}).dsn("data"); err != nil || got != "postgres://ui:"+secret+"@env.example/ui" {
		t.Errorf("env: %q %v", got, err)
	}
	if v, ok := os.LookupEnv(databaseEnv); ok {
		t.Errorf("%s left for runs to inherit: %q", databaseEnv, v)
	}
	for _, c := range []struct {
		src     databaseSource
		want    string
		wantErr bool
	}{
		{databaseSource{}, filepath.Join("data", "conn3x-ui.db"), false},
		{databaseSource{file: file}, "postgres://ui:" + secret + "@db.example/ui", false},
		{databaseSource{url: "postgres://ui@db.example/ui?sslmode=verify-full"}, "postgres://ui@db.example/ui?sslmode=verify-full", false},
		{databaseSource{url: "postgres://ui:" + secret + "@db.example/ui"}, "", true},
		{databaseSource{url: "postgres://ui:@db.example/ui"}, "", true},
		{databaseSource{url: "postgres://db.example/ui?password=" + secret}, "", true},
		{databaseSource{url: "postgres://ui@db.example/ui", file: file}, "", true},
		{databaseSource{url: "mysql://ui:" + secret + "@db.example/ui"}, "", true},
	} {
		got, err := c.src.dsn("data")
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%+v: %q %v", c.src, got, err)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("error quotes the password: %v", err)
		}
	}
}

// Weak ways of reaching PostgreSQL are warned about at start, and the
// warnings never quote the URL.
func TestDatabaseWarnings(t *testing.T) {
	t.Setenv("PGPASSFILE", "")
	t.Setenv("PGSSLCERT", "")
	for dsn, want := range map[string]int{
		filepath.Join("data", "conn3x-ui.db"):                                  0,
		"postgres://ui:s3cret@127.0.0.1/ui":                                    0,
		"postgres://ui:s3cret@localhost/ui?sslmode=disable":                    0,
		"postgres://ui:s3cret@db.example/ui?sslmode=verify-full":               0,
		"postgres://ui@db.example/ui?sslmode=verify-full&sslcert=/c&sslkey=/k": 0,
		"postgres://ui@127.0.0.1/ui":                                           1, // trust or peer
		"postgres://ui:s3cret@db.example/ui":                                   1, // sslmode=prefer
		"postgres://ui:s3cret@db.example/ui?sslmode=require":                   1,
		"postgres://ui@db.example/ui":                                          2,
		"postgres://ui@/ui?host=/run/postgresql":                               1,
	} {
		got := databaseWarnings(dsn)
		if len(got) != want {
			t.Errorf("%s: %q", dsn, got)
		}
		for _, w := range got {
			if strings.Contains(w, "s3cret") || strings.Contains(w, "db.example") {
				t.Errorf("warning quotes the URL: %s", w)
			}
		}
	}
}
