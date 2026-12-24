// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package web

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/conn3xorg/conn3x-ui/internal/store"
)

// OIDC signs people in with one OpenID Connect provider: the authorization
// code flow with PKCE, a state and a nonce.
// shortcut: one provider; more providers are the rest of #892.
type OIDC struct {
	// Issuer is the provider's issuer URL, as it states it.
	Issuer string
	// EmailDomain, when set, is the only domain whose verified emails may
	// sign in.
	EmailDomain string
	// GroupsClaim names the ID token claim that lists the user's groups.
	// AdminGroup's members are site admins, and GroupRoles give roles on
	// projects; with neither, groups change nothing.
	GroupsClaim string
	AdminGroup  string
	GroupRoles  []GroupRole
	oauth       oauth2.Config
	verifier    *oidc.IDTokenVerifier
	client      *http.Client
	// key signs the cookie that carries a sign-in to the callback. It's
	// made at start, so a restart drops sign-ins halfway through, unless
	// UseKey gives it one that lasts.
	key []byte
}

// UseKey signs sign-in cookies with key from now on: one every instance
// on a shared database has, so a sign-in started on one can finish on
// another.
func (o *OIDC) UseKey(key []byte) { o.key = key }

// flowTTL is how long a person has at the provider before the sign-in
// they started expires.
const flowTTL = 10 * time.Minute

// NewOIDC discovers the provider at issuer, from its
// /.well-known/openid-configuration.
func NewOIDC(ctx context.Context, issuer, clientID, clientSecret, redirectURL, emailDomain string) (*OIDC, error) {
	o := &OIDC{EmailDomain: strings.ToLower(strings.TrimPrefix(emailDomain, "@")), client: &http.Client{Timeout: 10 * time.Second}, key: []byte(store.Token(32))}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, o.client), issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	var meta struct {
		Issuer string `json:"issuer"`
	}
	if err := p.Claims(&meta); err != nil {
		return nil, err
	}
	o.Issuer = meta.Issuer
	o.oauth = oauth2.Config{ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL, Endpoint: p.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
	o.verifier = p.Verifier(&oidc.Config{ClientID: clientID})
	return o, nil
}

// seal signs values and an expiry into a cookie value. The values must
// not hold a dot.
func (o *OIDC) seal(values ...string) string { return seal(o.key, values...) }

// unseal checks a cookie value from seal and returns its n values, or nil
// when it's forged or expired.
func (o *OIDC) unseal(c string, n int) []string { return unseal(o.key, c, n) }

func seal(key []byte, values ...string) string {
	v := strings.Join(append(values, strconv.FormatInt(time.Now().Add(flowTTL).Unix(), 10)), ".")
	m := hmac.New(sha256.New, key)
	m.Write([]byte(v))
	return v + "." + hex.EncodeToString(m.Sum(nil))
}

func unseal(key []byte, c string, n int) []string {
	i := strings.LastIndexByte(c, '.')
	if i < 0 {
		return nil
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(c[:i]))
	if !hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(c[i+1:])) {
		return nil
	}
	parts := strings.Split(c[:i], ".")
	if len(parts) != n+1 {
		return nil
	}
	if exp, err := strconv.ParseInt(parts[n], 10, 64); err != nil || time.Now().Unix() > exp {
		return nil
	}
	return parts[:n]
}

// oidcStart sends the browser to the provider, with the state, nonce and
// PKCE verifier in a signed cookie only this UI reads back.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		http.NotFound(w, r)
		return
	}
	state, nonce, verifier := store.Token(16), store.Token(16), oauth2.GenerateVerifier()
	s.setCookie(w, r, "oidc", s.OIDC.seal(state, nonce, verifier), flowTTL)
	http.Redirect(w, r, s.OIDC.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

var oauthError = regexp.MustCompile(`^[a-z_]{1,64}$`)

// oidcCallback is where the provider sends the browser back. It checks the
// state, trades the code for tokens, verifies the ID token and its nonce,
// then signs in the user linked to its issuer and subject, making one the
// first time. No token is logged or kept.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		http.NotFound(w, r)
		return
	}
	o, q := s.OIDC, r.URL.Query()
	s.setCookie(w, r, "oidc", "", -1)
	u, err := s.oidcUser(r, o, q.Get("code"), q.Get("state"), q.Get("error"))
	if err != nil {
		s.audit(r.Context(), u, store.Project{}, "sign-in failed", "OIDC: "+err.Error())
		s.loginForm(w, r, http.StatusUnauthorized, "Single sign-on didn't work. Try again; if it keeps failing, a site admin can read why in the audit log.")
		return
	}
	tok, _, err := s.Store.OpenSession(r.Context(), u.ID, sessionTTL)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.audit(r.Context(), u, store.Project{}, "sign-in", "OIDC, "+o.Issuer)
	s.setCookie(w, r, "session", tok, sessionTTL)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// oidcUser runs the callback's checks and returns the user to sign in.
// The error is the reason for the audit log, never a token; the user is
// set when the reason is about them.
func (s *Server) oidcUser(r *http.Request, o *OIDC, code, state, providerErr string) (store.User, error) {
	flow := o.unseal(s.cookie(r, "oidc"), 3)
	switch {
	case providerErr != "":
		if !oauthError.MatchString(providerErr) {
			providerErr = "unreadable"
		}
		return store.User{}, errors.New("the provider said " + providerErr)
	case flow == nil:
		return store.User{}, errors.New("no sign-in in progress, or it expired")
	case !sameToken(state, flow[0]):
		return store.User{}, errors.New("state mismatch")
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), o.client), 15*time.Second)
	defer cancel()
	tok, err := o.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow[2]))
	if err != nil {
		// A failed exchange's error has the provider's error code, no token.
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && oauthError.MatchString(re.ErrorCode) {
			return store.User{}, errors.New("code exchange refused: " + re.ErrorCode)
		}
		s.Log.Printf("OIDC code exchange: %v", err)
		return store.User{}, errors.New("code exchange failed")
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return store.User{}, errors.New("no ID token")
	}
	idt, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		// go-oidc's errors name the claim that failed, not the token.
		return store.User{}, fmt.Errorf("ID token rejected: %w", err)
	}
	if !sameToken(idt.Nonce, flow[1]) {
		return store.User{}, errors.New("nonce mismatch")
	}
	var c struct {
		Email             string `json:"email"`
		EmailVerified     any    `json:"email_verified"`
		PreferredUsername string `json:"preferred_username"`
	}
	var all map[string]any
	if err := idt.Claims(&c); err != nil {
		return store.User{}, fmt.Errorf("ID token claims: %w", err)
	}
	if err := idt.Claims(&all); err != nil {
		return store.User{}, fmt.Errorf("ID token claims: %w", err)
	}
	if o.EmailDomain != "" {
		// Some providers send email_verified as the string "true".
		verified := c.EmailVerified == true || c.EmailVerified == "true"
		if _, domain, _ := strings.Cut(strings.ToLower(c.Email), "@"); !verified || domain != o.EmailDomain {
			return store.User{}, fmt.Errorf("no verified email in %s", o.EmailDomain)
		}
	}
	// The subject alone says who it is: an email or name may be reused.
	u, err := s.Store.OIDCUser(r.Context(), o.Issuer, idt.Subject)
	if errors.Is(err, store.ErrNotFound) {
		u, err = s.createOIDCUser(r, o.Issuer, "OIDC", idt.Subject, c.PreferredUsername, c.Email)
	}
	if err != nil {
		return store.User{}, err
	}
	if u.Disabled {
		return u, errors.New("disabled user")
	}
	return s.syncGroups(r, o.AdminGroup, o.GroupRoles, "OIDC group", u, groups(all, cmp.Or(o.GroupsClaim, "groups")))
}

// GroupRole gives the members of an OIDC group a role on a project, by
// the project's name.
type GroupRole struct{ Group, Project, Role string }

// ParseGroupRole reads GROUP=PROJECT:ROLE, as -oidc-role and -github-role
// take it.
func ParseGroupRole(s string) (GroupRole, error) {
	g, rest, ok := strings.Cut(s, "=")
	i := strings.LastIndex(rest, ":")
	if !ok || g == "" || i <= 0 || !slices.Contains(store.Roles, rest[i+1:]) {
		return GroupRole{}, fmt.Errorf("%q must be GROUP=PROJECT:ROLE, with a role one of %s", s, strings.Join(store.Roles, ", "))
	}
	return GroupRole{Group: g, Project: rest[:i], Role: rest[i+1:]}, nil
}

// groups reads the groups claim: a list of strings, or one string.
func groups(claims map[string]any, name string) []string {
	switch v := claims[name].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, g := range v {
			if s, ok := g.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// syncGroups sets u's site admin bit and group roles from the groups their
// provider says they're in, OIDC groups or GitHub teams, at each sign-in,
// and audits what changed. A role an admin set by hand wins over a
// group's, and the last site admin is never demoted. kind names the groups
// in the audit log.
func (s *Server) syncGroups(r *http.Request, adminGroup string, groupRoles []GroupRole, kind string, u store.User, have []string) (store.User, error) {
	if adminGroup == "" && len(groupRoles) == 0 {
		return u, nil
	}
	ctx := r.Context()
	in := func(g string) bool { return slices.Contains(have, g) }
	if adminGroup != "" && in(adminGroup) != u.Admin {
		switch err := s.Store.SetAdmin(ctx, u.ID, in(adminGroup)); {
		case errors.Is(err, store.ErrLastAdmin):
			s.audit(ctx, u, store.Project{}, "user edit", u.Name+": stays a site admin, as the last one, though not in "+adminGroup)
		case err != nil:
			return u, err
		default:
			s.audit(ctx, u, store.Project{}, "user edit", fmt.Sprintf("%s: site admin %v, from %s %s", u.Name, in(adminGroup), kind, adminGroup))
		}
	}
	if len(groupRoles) > 0 {
		ps, err := s.Store.Projects(ctx)
		if err != nil {
			return u, err
		}
		byName := map[string]int64{}
		for _, p := range ps {
			byName[strings.ToLower(p.Name)] = p.ID
		}
		want := map[int64]string{}
		for _, gr := range groupRoles {
			pid, ok := byName[strings.ToLower(gr.Project)]
			if !ok || !in(gr.Group) {
				continue
			}
			if !store.RoleAtLeast(want[pid], gr.Role) {
				want[pid] = gr.Role // the highest role any of their groups gives
			}
		}
		changes, err := s.Store.SyncGroupRoles(ctx, u.ID, want)
		if err != nil {
			return u, err
		}
		for _, c := range changes {
			s.audit(ctx, u, store.Project{}, "role change", u.Name+", from "+kind+"s: "+c)
		}
	}
	return s.Store.User(ctx, u.ID)
}

var notNameChar = regexp.MustCompile(`[^A-Za-z0-9._@-]+`)

// createOIDCUser makes the user for a subject's first sign-in through a
// provider, OIDC or GitHub, with no roles and not a site admin. Their name
// is the preferred username or email; when another user has it, a short
// hash of the subject goes on the end, so nobody takes over an account by
// picking its name. via names the provider in the audit log.
func (s *Server) createOIDCUser(r *http.Request, issuer, via, subject, username, email string) (store.User, error) {
	name := cmp.Or(notNameChar.ReplaceAllString(cmp.Or(username, email), ""), "user")
	name = name[:min(len(name), 50)]
	sum := sha256.Sum256([]byte(issuer + " " + subject))
	var id int64
	var err error
	for _, n := range []string{name, name + "-" + hex.EncodeToString(sum[:4])} {
		if !userName.MatchString(n) {
			continue
		}
		if id, err = s.Store.CreateOIDCUser(r.Context(), n, issuer, subject); err == nil {
			break
		}
		if !store.IsDuplicate(err) {
			return store.User{}, err
		}
	}
	if id == 0 {
		return store.User{}, errors.New("no free user name for " + name)
	}
	u, err := s.Store.User(r.Context(), id)
	if err == nil {
		s.audit(r.Context(), u, store.Project{}, "user create", u.Name+", from "+via+", "+issuer)
	}
	return u, err
}

// TurnPasswordOff readies the UI to start with password sign-in off. It
// refuses unless single sign-on is set up, OIDC or GitHub, given by their
// issuers, and a site admin who isn't disabled signs in with it, since
// otherwise nobody could sign in to make one. Then it ends every session
// of a user with no sign-on link: those were opened with a password.
func TurnPasswordOff(ctx context.Context, st *store.Store, issuers ...string) error {
	if len(issuers) == 0 {
		return errors.New("password sign-in can only be turned off with OIDC or GitHub sign-in set up")
	}
	admins := 0
	for _, iss := range issuers {
		n, err := st.OIDCAdmins(ctx, iss)
		if err != nil {
			return err
		}
		admins += n
	}
	if admins == 0 {
		return errors.New("password sign-in stays on until a site admin signs in with single sign-on: sign in that way once, make that user a site admin under Users, then restart with password sign-in off")
	}
	ended, err := st.EndPasswordSessions(ctx)
	if err == nil && ended > 0 {
		err = st.Audit(ctx, store.Entry{Action: "password sessions ended", Detail: fmt.Sprintf("%d, as password sign-in is off", ended)})
	}
	return err
}
