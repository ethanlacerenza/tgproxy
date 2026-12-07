// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Session stages:
//
//	mfa     password accepted, TOTP code (or recovery code) still required
//	enroll  password accepted, the user has no MFA yet and must set it up now
//	full    fully signed in
const (
	stageMFA    = "mfa"
	stageEnroll = "enroll"
	stageFull   = "full"
)

const preAuthTTL = 5 * time.Minute

type Session struct {
	PubID    string  `json:"pub_id"` // displayable ID (to list and revoke); grants no access
	Hash     string  `json:"hash"`   // SHA-256 of the cookie secret; the secret itself never touches disk
	User     string  `json:"user"`
	Stage    string  `json:"stage"`
	CSRF     string  `json:"csrf"`
	Created  float64 `json:"created"`
	LastSeen float64 `json:"last_seen"`
	Expires  float64 `json:"expires"` // absolute expiry
	IP       string  `json:"ip"`
	UA       string  `json:"ua"`
	MFAFails int     `json:"-"`
	// TOTP secret offered during setup; kept in memory only
	PendingTOTP string `json:"-"`
}

type SessionStore struct {
	mu    sync.Mutex
	path  string
	idle  time.Duration
	max   time.Duration
	m     map[string]*Session
	dirty bool
}

func newSessionStore(path string, idle, max time.Duration) *SessionStore {
	return &SessionStore{path: path, idle: idle, max: max, m: map[string]*Session{}}
}

func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (s *SessionStore) load() {
	var list []*Session
	if err := readJSONFile(s.path, &list); err != nil {
		return
	}
	now := nowF()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range list {
		if x.Stage == stageFull && x.Expires > now && now-x.LastSeen < s.idle.Seconds() {
			s.m[x.Hash] = x
		}
	}
}

func (s *SessionStore) save() {
	s.mu.Lock()
	list := []*Session{}
	for _, x := range s.m {
		if x.Stage == stageFull { // half-finished sign-ins stay in memory only
			cp := *x
			list = append(list, &cp)
		}
	}
	s.dirty = false
	s.mu.Unlock()
	if err := writeJSONFile(s.path, list); err != nil {
		slog.Error("saving sessions", "err", err)
	}
}

func (s *SessionStore) saveLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.save()
			return
		case <-t.C:
			s.mu.Lock()
			now := nowF()
			for k, x := range s.m {
				if s.expiredLocked(x, now) {
					delete(s.m, k)
					s.dirty = true
				}
			}
			d := s.dirty
			s.mu.Unlock()
			if d {
				s.save()
			}
		}
	}
}

func (s *SessionStore) expiredLocked(x *Session, now float64) bool {
	if now >= x.Expires {
		return true
	}
	return x.Stage == stageFull && now-x.LastSeen >= s.idle.Seconds()
}

// create opens a new session and returns the secret for the cookie.
func (s *SessionStore) create(user, stage, ip, ua string) (string, Session) {
	secret := randToken(32)
	now := nowF()
	ttl := preAuthTTL
	if stage == stageFull {
		ttl = s.max
	}
	if len(ua) > 200 {
		ua = ua[:200]
	}
	x := &Session{PubID: randToken(9), Hash: hashSecret(secret), User: user, Stage: stage, CSRF: randToken(24),
		Created: now, LastSeen: now, Expires: now + ttl.Seconds(), IP: ip, UA: ua}
	s.mu.Lock()
	s.m[x.Hash] = x
	s.dirty = true
	s.mu.Unlock()
	return secret, *x
}

// get finds the session for a secret and optionally updates its last use.
func (s *SessionStore) get(secret string, touch bool) (Session, bool) {
	if secret == "" || len(secret) > 100 {
		return Session{}, false
	}
	h := hashSecret(secret)
	now := nowF()
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[h]
	if x == nil {
		return Session{}, false
	}
	if s.expiredLocked(x, now) {
		delete(s.m, h)
		s.dirty = true
		return Session{}, false
	}
	if touch {
		x.LastSeen = now
		s.dirty = true
	}
	return *x, true
}

func (s *SessionStore) mutate(secret string, fn func(x *Session)) bool {
	h := hashSecret(secret)
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[h]
	if x == nil {
		return false
	}
	fn(x)
	s.dirty = true
	return true
}

// promote moves a session to a new stage with a fresh secret and CSRF token
// (session fixation defence). It returns the new secret.
func (s *SessionStore) promote(oldSecret, stage string) (string, Session, error) {
	oh := hashSecret(oldSecret)
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[oh]
	if x == nil {
		return "", Session{}, errors.New("session expired")
	}
	delete(s.m, oh)
	secret := randToken(32)
	now := nowF()
	n := *x
	n.Hash, n.Stage, n.CSRF, n.LastSeen, n.MFAFails, n.PendingTOTP = hashSecret(secret), stage, randToken(24), now, 0, ""
	if stage == stageFull {
		n.Created, n.Expires, n.PubID = now, now+s.max.Seconds(), randToken(9)
	}
	s.m[n.Hash] = &n
	s.dirty = true
	return secret, n, nil
}

func (s *SessionStore) destroy(secret string) {
	s.mu.Lock()
	delete(s.m, hashSecret(secret))
	s.dirty = true
	s.mu.Unlock()
}

// destroyUser closes all sessions of a user, optionally except one.
func (s *SessionStore) destroyUser(user, exceptHash string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, x := range s.m {
		if x.User == user && k != exceptHash {
			delete(s.m, k)
			n++
		}
	}
	if n > 0 {
		s.dirty = true
	}
	return n
}

func (s *SessionStore) destroyPub(user, pub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, x := range s.m {
		if x.User == user && x.PubID == pub {
			delete(s.m, k)
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *SessionStore) listUser(user string) []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowF()
	out := []Session{}
	for _, x := range s.m {
		if x.User == user && x.Stage == stageFull && !s.expiredLocked(x, now) {
			out = append(out, *x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	return out
}

// ---------------------------------------------------------------- cookie

func (a *App) cookieName() string {
	if a.cfg.CookieSecure {
		return "__Host-tgp_sid" // the __Host- prefix enforces Secure, Path=/ and no Domain
	}
	return "tgp_sid"
}

func (a *App) setSessionCookie(w http.ResponseWriter, secret string, stage string) {
	maxAge := int(preAuthTTL.Seconds())
	if stage == stageFull {
		maxAge = int(a.cfg.SessionMax.Seconds())
	}
	// Secure is true unless TGPROXY_ENV=development over plain HTTP
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(), Value: secret, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
}

func (a *App) clearSessionCookie(w http.ResponseWriter) {
	// Secure is true unless TGPROXY_ENV=development over plain HTTP
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
}

func (a *App) sessionSecret(r *http.Request) string {
	c, err := r.Cookie(a.cookieName())
	if err != nil {
		return ""
	}
	return c.Value
}
