// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TokenPrefix starts every API token, so a scanner can spot a leaked one.
const TokenPrefix = "c3ui_"

// A token's scope: a read token only reads /api/, a run token can also
// start a plan or a drift check where its user could.
const (
	ScopeRead = "read"
	ScopeRun  = "run"
)

// APIToken is a token a user made for scripts, without its value.
type APIToken struct {
	ID    int64
	Name  string
	Scope string
	// ProjectID is the one project a run token may start runs on, 0 for
	// any its user may; ProjectName is its name.
	ProjectID   int64
	ProjectName string
	CreatedAt   string
	ExpiresAt   string
	LastUsedAt  string
}

func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// CreateAPIToken makes a token for a user that expires after days, with
// scope, bound to projectID unless it's 0, and returns it. Only its hash is
// kept, so it can't be shown again.
func (s *Store) CreateAPIToken(ctx context.Context, userID int64, name string, days int, scope string, projectID int64) (string, error) {
	b := make([]byte, 32)
	rand.Read(b)
	token := TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	t := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, "INSERT INTO api_tokens (user_id, name, hash, created_at, expires_at, scope, project_id) VALUES (?, ?, ?, ?, ?, ?, NULLIF(?, 0))",
		userID, name, tokenHash(token), t.Format(time.RFC3339), t.AddDate(0, 0, days).Format(time.RFC3339), scope, projectID)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return "", fmt.Errorf("you already have a token called %s", name)
	}
	return token, err
}

// APITokens returns a user's tokens, newest first.
func (s *Store) APITokens(ctx context.Context, userID int64) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+tokenCols+" FROM api_tokens t LEFT JOIN projects p ON p.id = t.project_id WHERE t.user_id=? ORDER BY t.id DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

const tokenCols = "t.id, t.name, t.scope, coalesce(t.project_id, 0), coalesce(p.name, ''), t.created_at, t.expires_at, t.last_used_at"

func scanToken(row interface{ Scan(...any) error }, extra ...any) (APIToken, error) {
	var t APIToken
	err := row.Scan(append([]any{&t.ID, &t.Name, &t.Scope, &t.ProjectID, &t.ProjectName, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt}, extra...)...)
	return t, err
}

// DeleteAPIToken revokes one of a user's tokens and returns its name.
func (s *Store) DeleteAPIToken(ctx context.Context, userID, id int64) (string, error) {
	var name string
	err := s.db.QueryRowContext(ctx, "DELETE FROM api_tokens WHERE user_id=? AND id=? RETURNING name", userID, id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return name, err
}

// TokenUser is the user a token signs in as, if it's unexpired and they
// aren't disabled, and the token. It notes when the token was used. The
// user is read afresh each time, so a token never has more than its user
// has now.
func (s *Store) TokenUser(ctx context.Context, token string) (User, APIToken, error) {
	var u User
	if !strings.HasPrefix(token, TokenPrefix) {
		return u, APIToken{}, ErrNotFound
	}
	h := tokenHash(token)
	t, err := scanToken(s.db.QueryRowContext(ctx, "SELECT "+tokenCols+", u.id, u.name, u.admin, u.disabled, u.oidc_subject IS NOT NULL FROM api_tokens t JOIN users u ON u.id = t.user_id LEFT JOIN projects p ON p.id = t.project_id WHERE t.hash=? AND t.expires_at > ? AND u.disabled = 0",
		h, now()), &u.ID, &u.Name, &u.Admin, &u.Disabled, &u.OIDC)
	if errors.Is(err, sql.ErrNoRows) {
		return u, t, ErrNotFound
	}
	if err != nil {
		return u, t, err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE api_tokens SET last_used_at=? WHERE hash=?", now(), h)
	return u, t, err
}
