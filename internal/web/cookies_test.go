// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// cookieLog keeps every cookie the UI sets on a client.
type cookieLog struct {
	next http.RoundTripper
	mu   sync.Mutex
	set  []*http.Cookie
}

func (l *cookieLog) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r)
	if err == nil {
		l.mu.Lock()
		l.set = append(l.set, resp.Cookies()...)
		l.mu.Unlock()
	}
	return resp, err
}

func (l *cookieLog) names() map[string]bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := map[string]bool{}
	for _, c := range l.set {
		m[c.Name] = true
	}
	return m
}

// checkHost fails unless every cookie set is one a browser takes with
// the __Host- prefix.
func (l *cookieLog) checkHost(t *testing.T) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.set) == 0 {
		t.Fatal("no cookies set")
	}
	for _, c := range l.set {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || c.Path != "/" || c.Domain != "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Errorf("cookie %s: Secure=%v Path=%q Domain=%q HttpOnly=%v SameSite=%v", c.Name, c.Secure, c.Path, c.Domain, c.HttpOnly, c.SameSite)
		}
	}
}

func logCookies(c *client) *cookieLog {
	next := c.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	l := &cookieLog{next: next}
	c.Transport = l
	return l
}

// tlsEnv is a UI served over TLS, with the admin made at first start.
type tlsEnv struct {
	st  *store.Store
	srv *Server
	*client
	log *cookieLog
}

// startTLS serves a UI over TLS; setup runs on it before it starts.
func startTLS(t *testing.T, setup func(h *Server, base string)) tlsEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if id, err := st.CreateUser(context.Background(), "admin", "pw"); err != nil || st.SetUser(context.Background(), id, true, false) != nil {
		t.Fatal(err)
	}
	h := New(st, nil)
	srv := httptest.NewUnstartedServer(h)
	base := "https://" + srv.Listener.Addr().String()
	if setup != nil {
		setup(h, base)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := newClient(t, base)
	c.Transport = srv.Client().Transport
	return tlsEnv{st, h, c, logCookies(c)}
}

func TestCookiesOverTLS(t *testing.T) {
	e := startTLS(t, nil)

	// Sign in, use a form with the session's CSRF token, sign out.
	e.login(t)
	if _, body := e.get("/"); !strings.Contains(body, ">admin</small>") {
		t.Fatalf("not signed in over TLS:\n%s", body)
	}
	if resp := e.post("/projects", url.Values{"name": {"x"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST without CSRF over TLS: %d", resp.StatusCode)
	}
	if resp := e.post("/logout", url.Values{"csrf": {e.csrf("/")}}); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("sign-out over TLS: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, _ := e.get("/"); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("still signed in after sign-out: %d", resp.StatusCode)
	}

	e.log.checkHost(t)
	if n := e.log.names(); !n["__Host-csrf"] || !n["__Host-session"] {
		t.Errorf("cookies set: %v", n)
	}
}

// Sign-out deletes the session cookie with Max-Age=0, not just empties it.
func TestSignOutExpiresCookie(t *testing.T) {
	e := setup(t)
	e.login(t)
	resp := e.post("/logout", url.Values{"csrf": {e.csrf("/")}})
	var found bool
	for _, h := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(h, "session=;") {
			found = true
			if !strings.Contains(h, "Max-Age=0") {
				t.Errorf("sign-out cookie doesn't expire: %s", h)
			}
		}
	}
	if !found {
		t.Errorf("sign-out set no session cookie: %v", resp.Header.Values("Set-Cookie"))
	}
}

// A bare-named cookie over TLS is ignored, not migrated: anyone on a
// sibling subdomain or the plain-http path could have planted it.
func TestBareCookieIgnoredOverTLS(t *testing.T) {
	e := startTLS(t, nil)
	u, _ := url.Parse(e.base)
	admin, err := e.st.UserNamed(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.st.OpenSession(context.Background(), admin.ID, sessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	e.Jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: tok, Path: "/"}})
	if resp, _ := e.get("/"); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Errorf("bare session cookie signed in over TLS: %d", resp.StatusCode)
	}
	// The prefixed name works, so the refusal above is the name's.
	e.Jar.SetCookies(u, []*http.Cookie{{Name: "__Host-session", Value: tok, Path: "/"}})
	if resp, _ := e.get("/"); resp.StatusCode != http.StatusOK {
		t.Errorf("__Host-session didn't sign in: %d", resp.StatusCode)
	}

	// A planted bare csrf cookie isn't kept, and doesn't pass the
	// double-submit check.
	f := startTLS(t, nil)
	planted := strings.Repeat("ab", 32)
	f.Jar.SetCookies(u, []*http.Cookie{{Name: "csrf", Value: planted, Path: "/"}})
	if got := f.csrf("/login"); got == planted {
		t.Error("a planted bare csrf cookie was kept over TLS")
	}
	if resp := f.post("/login", url.Values{"csrf": {planted}, "name": {"admin"}, "password": {"pw"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("planted bare csrf over TLS: %d, want 403", resp.StatusCode)
	}
}

func TestCookiesOverPlainHTTP(t *testing.T) {
	e := setup(t)
	l := logCookies(e.client)
	e.login(t)
	for _, c := range l.set {
		if strings.HasPrefix(c.Name, "__Host-") || c.Secure {
			t.Errorf("plain http on loopback set %s Secure=%v", c.Name, c.Secure)
		}
	}
	if n := l.names(); !n["csrf"] || !n["session"] {
		t.Errorf("cookies set: %v", n)
	}
}

// Behind a TLS proxy the connection is plain, and an https -public-url
// says the browser is on TLS.
func TestCookiesBehindTLSProxy(t *testing.T) {
	e := setup(t)
	e.runner.PublicURL = "https://conn3x.example.com"
	l := logCookies(e.client)
	e.csrf("/login")
	l.checkHost(t)
	// An http -public-url keeps the bare names.
	g := setup(t)
	g.runner.PublicURL = "http://conn3x.example.com"
	k := logCookies(g.client)
	g.csrf("/login")
	if n := k.names(); !n["csrf"] || n["__Host-csrf"] {
		t.Errorf("http -public-url changed the cookie name: %v", n)
	}
	// Forwarded headers decide nothing.
	f := setup(t)
	m := logCookies(f.client)
	req, _ := http.NewRequest("GET", f.base+"/login", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Forwarded", "proto=https")
	resp, err := f.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := m.names(); !n["csrf"] || n["__Host-csrf"] {
		t.Errorf("X-Forwarded-Proto changed the cookie name: %v", n)
	}
}

func TestOIDCOverTLS(t *testing.T) {
	p := newIDP(t)
	var err error
	e := startTLS(t, func(h *Server, base string) {
		if h.OIDC, err = NewOIDC(context.Background(), p.URL, clientID, clientSecret, base+"/login/oidc/callback", ""); err != nil {
			t.Fatal(err)
		}
	})
	o := oidcEnv{e.st, e.srv, p, e.client}
	if resp, body := o.signIn(t, "sam", nil); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("sign-in over TLS: %d\n%s", resp.StatusCode, body)
	}
	if _, body := o.get("/"); !strings.Contains(body, ">sam</small>") {
		t.Fatalf("home after sign-in:\n%s", body)
	}
	e.log.checkHost(t)
	if n := e.log.names(); !n["__Host-oidc"] || !n["__Host-session"] {
		t.Errorf("cookies set: %v", n)
	}
}

// The CSRF cookie must be a whole 32-byte token: one a byte short or
// long, or of odd length, is replaced.
func TestLoginCSRFCookieLength(t *testing.T) {
	for _, n := range []int{62, 63, 65, 66} {
		e := setup(t)
		u, _ := url.Parse(e.base)
		bad := strings.Repeat("a", n)
		e.Jar.SetCookies(u, []*http.Cookie{{Name: "csrf", Value: bad}})
		if got := e.csrf("/login"); got == bad || len(got) != 64 {
			t.Errorf("%d-character csrf cookie kept: %q", n, got)
		}
	}
}
