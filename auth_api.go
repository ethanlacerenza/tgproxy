// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
)

// ---------------------------------------------------------------- middleware

type sessCtx struct {
	secret string
	s      Session
}

func sessionFrom(r *http.Request) (string, Session) {
	v, _ := r.Context().Value(ctxSession).(sessCtx)
	return v.secret, v.s
}

const (
	allowFull      = iota // full access
	allowPassword         // full access even when a password change is pending
	allowPreAuthOK        // intermediate sign-in stages (mfa / enroll)
)

// admin guards the console API: rate limit, valid session, correct sign-in
// stage, and CSRF token plus same origin for state-changing requests.
func (a *App) admin(level int, stages []string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		noStore(w)
		ip := a.clientIP(r)
		if ok, d := a.adminLimit.Allow(ip); !ok {
			retryJSON(w, d, "Too many requests. Wait a few seconds.")
			return
		}
		secret := a.sessionSecret(r)
		// inactivity is measured on user actions: the live stream and automatic
		// refreshes (X-Background header) do not keep the session alive
		touch := !strings.HasSuffix(r.URL.Path, "/stream") && r.Header.Get("X-Background") != "1"
		s, ok := a.sessions.get(secret, touch)
		if !ok {
			if secret != "" {
				a.clearSessionCookie(w)
			}
			apiErrorCode(w, 401, "session_expired", "Your session has expired. Sign in again.")
			return
		}
		stageOK := false
		for _, st := range stages {
			if s.Stage == st {
				stageOK = true
			}
		}
		if !stageOK {
			apiErrorCode(w, 403, "wrong_stage", "Finish signing in first.")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !a.sameOrigin(r) {
				secWarn(r.Context(), "csrf_origin_mismatch", "user", s.User, "ip", ip, "origin", r.Header.Get("Origin"))
				apiErrorCode(w, 403, "bad_origin", "Request blocked: it came from another origin.")
				return
			}
			if t := r.Header.Get("X-CSRF-Token"); t == "" || subtle.ConstantTimeCompare([]byte(t), []byte(s.CSRF)) != 1 {
				secWarn(r.Context(), "csrf_token_invalid", "user", s.User, "ip", ip)
				apiErrorCode(w, 403, "csrf", "Invalid security token. Reload the page.")
				return
			}
		}
		u, valid := a.users.sessionValid(s.User, s.Created)
		if !valid {
			// user disabled or deleted, or sessions revoked from the CLI
			a.sessions.destroy(secret)
			a.clearSessionCookie(w)
			apiErrorCode(w, 401, "session_expired", "This session is no longer valid. Sign in again.")
			return
		}
		if level == allowFull && s.Stage == stageFull && u.MustChangePw {
			apiErrorCode(w, 403, "must_change_password", "Change your password to continue.")
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, sessCtx{secret: secret, s: s})
		h(w, r.WithContext(ctx))
	}
}

var fullOnly = []string{stageFull}

func (a *App) authed(h http.HandlerFunc) http.HandlerFunc { return a.admin(allowFull, fullOnly, h) }

func apiErrorCode(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": msg, "code": code})
}

func retryJSON(w http.ResponseWriter, d time.Duration, msg string) {
	secs := int(math.Ceil(d.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", fmt.Sprint(secs))
	writeJSON(w, 429, map[string]any{"error": msg, "code": "rate_limited", "retry_after": secs})
}

func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		apiErrorCode(w, 415, "content_type", "Unsupported request format.")
		return false
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apiErrorCode(w, 400, "bad_request", "Invalid request.")
		return false
	}
	return true
}

// ---------------------------------------------------------------- session state

func (a *App) sessionInfo(s Session) map[string]any {
	out := map[string]any{"authenticated": s.Stage == stageFull, "stage": s.Stage, "user": s.User,
		"csrf": s.CSRF, "version": version}
	if s.Stage == stageFull {
		u, _ := a.users.get(s.User)
		out["must_change_password"] = u.MustChangePw
		out["recovery_left"] = len(u.RecoveryCodes)
		out["idle_timeout"] = int(a.cfg.SessionIdle.Seconds())
		out["expires"] = s.Expires
	}
	return out
}

func (a *App) apiAuthSession(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	s, ok := a.sessions.get(a.sessionSecret(r), false)
	if !ok {
		writeJSON(w, 200, map[string]any{"authenticated": false, "stage": "", "setup_required": a.users.count() == 0})
		return
	}
	writeJSON(w, 200, a.sessionInfo(s))
}

// ---------------------------------------------------------------- login

func (a *App) authLimited(w http.ResponseWriter, r *http.Request) bool {
	if ok, d := a.authLimit.Allow(a.clientIP(r)); !ok {
		secWarn(r.Context(), "auth_rate_limited", "ip", a.clientIP(r))
		retryJSON(w, d, fmt.Sprintf("Too many attempts from this address. Try again in %s.", humanDur(d)))
		return true
	}
	return false
}

func humanDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		s := int(math.Ceil(d.Seconds()))
		if s == 1 {
			return "1 second"
		}
		return fmt.Sprintf("%d seconds", s)
	case d < time.Hour:
		m := int(math.Ceil(d.Minutes()))
		if m == 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", m)
	default:
		h := int(math.Ceil(d.Hours()))
		if h == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", h)
	}
}

func (a *App) lockedResponse(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", fmt.Sprint(int(d.Seconds())))
	writeJSON(w, 429, map[string]any{"code": "locked", "retry_after": int(d.Seconds()),
		"error": "Sign-in is locked after too many failed attempts. Try again in " + humanDur(d) + "."})
}

const genericLoginError = "Wrong username or password."

func (a *App) apiLogin(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if !a.sameOrigin(r) {
		apiErrorCode(w, 403, "bad_origin", "Request blocked: it came from another origin.")
		return
	}
	if a.authLimited(w, r) {
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, 4096, &body) {
		return
	}
	ip := a.clientIP(r)
	name := normUsername(body.Username)
	if name == "" || len(name) > 64 || body.Password == "" || len(body.Password) > 1024 {
		apiErrorCode(w, 400, "missing", "Enter your username and password.")
		return
	}
	if d := a.users.lockedFor(name); d > 0 {
		secWarn(r.Context(), "login_while_locked", "user", name, "ip", ip)
		a.lockedResponse(w, d)
		return
	}
	u, ok := a.users.checkPassword(name, body.Password)
	if !ok {
		locked := a.users.recordFailure(name)
		secWarn(r.Context(), "login_failed", "user", name, "ip", ip, "step", "password")
		if locked > 0 {
			secWarn(r.Context(), "account_locked", "user", name, "ip", ip, "duration", locked.String())
			a.lockedResponse(w, locked)
			return
		}
		apiErrorCode(w, 401, "invalid_credentials", genericLoginError)
		return
	}
	// close any previous session (even a half-finished one) and start clean
	if old := a.sessionSecret(r); old != "" {
		a.sessions.destroy(old)
	}
	stage := stageMFA
	if !u.mfaEnrolled() {
		stage = stageEnroll
		if u.EnrollBy > 0 && nowF() > u.EnrollBy {
			secWarn(r.Context(), "enroll_window_expired", "user", u.Username, "ip", ip)
			apiErrorCode(w, 403, "enroll_expired", "The time to set up two-factor authentication has run out. Ask an administrator to re-enable your account.")
			return
		}
	}
	secret, s := a.sessions.create(u.Username, stage, ip, r.UserAgent())
	a.setSessionCookie(w, secret, stage)
	secEvent(r.Context(), "login_password_ok", "user", u.Username, "ip", ip, "next", stage)
	writeJSON(w, 200, map[string]any{"stage": stage, "csrf": s.CSRF})
}

// failMFA counts a wrong code as a failed attempt on the account. After 5
// failures in the same session the user must start again from the password.
func (a *App) failMFA(w http.ResponseWriter, r *http.Request, secret string, s Session, what string) {
	locked := a.users.recordFailure(s.User)
	fails := 0
	a.sessions.mutate(secret, func(x *Session) { x.MFAFails++; fails = x.MFAFails })
	secWarn(r.Context(), "login_failed", "user", s.User, "ip", a.clientIP(r), "step", what)
	if locked > 0 {
		a.sessions.destroy(secret)
		a.clearSessionCookie(w)
		secWarn(r.Context(), "account_locked", "user", s.User, "ip", a.clientIP(r), "duration", locked.String())
		a.lockedResponse(w, locked)
		return
	}
	if fails >= 5 {
		a.sessions.destroy(secret)
		a.clearSessionCookie(w)
		apiErrorCode(w, 401, "restart", "Too many wrong codes. For your security, start again with your password.")
		return
	}
	msg := "Invalid or already used code. Make sure your phone sets its time automatically."
	if what == "recovery" {
		msg = "Invalid or already used recovery code."
	}
	writeJSON(w, 401, map[string]any{"error": msg, "code": "invalid_code", "attempts_left": 5 - fails})
}

func (a *App) completeLogin(w http.ResponseWriter, r *http.Request, secret string, s Session, extra map[string]any) {
	ip := a.clientIP(r)
	newSecret, ns, err := a.sessions.promote(secret, stageFull)
	if err != nil {
		apiErrorCode(w, 401, "restart", "Your session has expired. Sign in again.")
		return
	}
	failed, prevAt, prevIP := a.users.recordSuccess(s.User, ip)
	a.setSessionCookie(w, newSecret, stageFull)
	secEvent(r.Context(), "login_success", "user", s.User, "ip", ip)
	out := a.sessionInfo(ns)
	out["previous_login"] = map[string]any{"at": prevAt, "ip": prevIP}
	out["failed_since_last_login"] = failed
	for k, v := range extra {
		out[k] = v
	}
	writeJSON(w, 200, out)
}

func (a *App) apiMFA(w http.ResponseWriter, r *http.Request) {
	if a.authLimited(w, r) {
		return
	}
	secret, s := sessionFrom(r)
	var body struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !decodeBody(w, r, 1024, &body) {
		return
	}
	if d := a.users.lockedFor(s.User); d > 0 {
		a.sessions.destroy(secret)
		a.clearSessionCookie(w)
		a.lockedResponse(w, d)
		return
	}
	if body.RecoveryCode != "" {
		ok, left := a.users.useRecoveryCode(s.User, body.RecoveryCode)
		if !ok {
			a.failMFA(w, r, secret, s, "recovery")
			return
		}
		secWarn(r.Context(), "recovery_code_used", "user", s.User, "ip", a.clientIP(r), "remaining", left)
		a.completeLogin(w, r, secret, s, map[string]any{"used_recovery_code": true, "recovery_left": left})
		return
	}
	if !a.users.checkTOTP(s.User, body.Code) {
		a.failMFA(w, r, secret, s, "totp")
		return
	}
	a.completeLogin(w, r, secret, s, nil)
}

// apiMFASetup offers a new TOTP secret (enroll stage). The secret stays in the
// in-memory session until the user confirms it with a valid code.
func (a *App) apiMFASetup(w http.ResponseWriter, r *http.Request) {
	secret, s := sessionFrom(r)
	pending := s.PendingTOTP
	if pending == "" {
		pending = newTOTPSecret()
		a.sessions.mutate(secret, func(x *Session) { x.PendingTOTP = pending })
	}
	uri := otpauthURI(a.cfg.MFAIssuer, s.User, pending)
	qr, err := qrDataURI(uri)
	if err != nil {
		apiError(w, 500, "Could not generate the QR code")
		return
	}
	grouped := strings.TrimSpace(strings.Join(chunk(pending, 4), " "))
	writeJSON(w, 200, map[string]any{"secret": grouped, "uri": uri, "qr": qr, "issuer": a.cfg.MFAIssuer,
		"account": s.User, "digits": totpDigits, "period": totpPeriod})
}

func chunk(s string, n int) []string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	return append(out, s)
}

func (a *App) apiMFAEnroll(w http.ResponseWriter, r *http.Request) {
	if a.authLimited(w, r) {
		return
	}
	secret, s := sessionFrom(r)
	var body struct {
		Code string `json:"code"`
	}
	if !decodeBody(w, r, 1024, &body) {
		return
	}
	if s.PendingTOTP == "" {
		apiErrorCode(w, 409, "no_setup", "Generate the QR code first.")
		return
	}
	step := verifyTOTP(s.PendingTOTP, body.Code, time.Now(), -1)
	if step < 0 {
		a.failMFA(w, r, secret, s, "enroll")
		return
	}
	codes, err := a.users.enrollMFA(s.User, s.PendingTOTP, step)
	if err != nil {
		apiError(w, 500, "Could not save the MFA setup")
		return
	}
	secEvent(r.Context(), "mfa_enrolled", "user", s.User, "ip", a.clientIP(r))
	a.completeLogin(w, r, secret, s, map[string]any{"recovery_codes": codes})
}

func (a *App) apiLogout(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	secret := a.sessionSecret(r)
	if s, ok := a.sessions.get(secret, false); ok {
		// signing out a full session requires the CSRF token (no forced sign-out from other sites)
		if s.Stage == stageFull && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.CSRF)) != 1 {
			apiErrorCode(w, 403, "csrf", "Invalid security token. Reload the page.")
			return
		}
		a.sessions.destroy(secret)
		secEvent(r.Context(), "logout", "user", s.User, "ip", a.clientIP(r))
	}
	a.clearSessionCookie(w)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------------------------------------------------------------- account

func (a *App) apiAccount(w http.ResponseWriter, r *http.Request) {
	_, s := sessionFrom(r)
	u, _ := a.users.get(s.User)
	writeJSON(w, 200, map[string]any{
		"username": u.Username, "created_at": u.CreatedAt, "password_changed_at": u.PasswordChangedAt,
		"last_login_at": u.LastLoginAt, "last_login_ip": u.LastLoginIP, "mfa": u.mfaEnrolled(),
		"recovery_left": len(u.RecoveryCodes), "must_change_password": u.MustChangePw,
		"password_min": passwordMinLen, "password_max": passwordMaxLen,
	})
}

// reauth checks the password again (and the TOTP code when required) before
// sensitive account operations.
func (a *App) reauth(w http.ResponseWriter, r *http.Request, user, password, code string, needCode bool) bool {
	if d := a.users.lockedFor(user); d > 0 {
		a.lockedResponse(w, d)
		return false
	}
	if _, ok := a.users.checkPassword(user, password); !ok {
		locked := a.users.recordFailure(user)
		secWarn(r.Context(), "reauth_failed", "user", user, "ip", a.clientIP(r))
		if locked > 0 {
			secret, _ := sessionFrom(r)
			a.sessions.destroy(secret)
			a.clearSessionCookie(w)
			a.lockedResponse(w, locked)
			return false
		}
		apiErrorCode(w, 401, "invalid_password", "Your current password is wrong.")
		return false
	}
	if needCode && !a.users.checkTOTP(user, code) {
		a.users.recordFailure(user)
		apiErrorCode(w, 401, "invalid_code", "Invalid or already used authenticator code.")
		return false
	}
	return true
}

func (a *App) apiPasswordCheck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if !decodeBody(w, r, 4096, &body) {
		return
	}
	if err := checkPasswordPolicy(body.Password); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": policyMsg(err)})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func policyMsg(err error) string {
	m := err.Error()
	if errors.Is(err, errPassword) {
		m = strings.TrimPrefix(m, "password: ")
		m = strings.ToUpper(m[:1]) + m[1:]
	}
	return m
}

func (a *App) apiChangePassword(w http.ResponseWriter, r *http.Request) {
	if a.authLimited(w, r) {
		return
	}
	secret, s := sessionFrom(r)
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decodeBody(w, r, 4096, &body) {
		return
	}
	if !a.reauth(w, r, s.User, body.Current, "", false) {
		return
	}
	if err := a.users.setPassword(s.User, body.New); err != nil {
		writeJSON(w, 400, map[string]any{"error": policyMsg(err), "code": "policy"})
		return
	}
	// all other sessions are closed; this one gets a fresh ID
	n := a.sessions.destroyUser(s.User, hashSecret(secret))
	newSecret, ns, err := a.sessions.promote(secret, stageFull)
	if err == nil {
		a.setSessionCookie(w, newSecret, stageFull)
	}
	secEvent(r.Context(), "password_changed", "user", s.User, "ip", a.clientIP(r), "other_sessions_closed", n)
	out := a.sessionInfo(ns)
	out["other_sessions_closed"] = n
	writeJSON(w, 200, out)
}

func (a *App) apiRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	if a.authLimited(w, r) {
		return
	}
	_, s := sessionFrom(r)
	var body struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeBody(w, r, 4096, &body) {
		return
	}
	if !a.reauth(w, r, s.User, body.Password, body.Code, true) {
		return
	}
	codes, err := a.users.regenerateRecovery(s.User)
	if err != nil {
		apiError(w, 500, "Could not generate the codes")
		return
	}
	secEvent(r.Context(), "recovery_codes_regenerated", "user", s.User, "ip", a.clientIP(r))
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

func (a *App) apiSessions(w http.ResponseWriter, r *http.Request) {
	secret, s := sessionFrom(r)
	cur := hashSecret(secret)
	out := []map[string]any{}
	for _, x := range a.sessions.listUser(s.User) {
		out = append(out, map[string]any{"id": x.PubID, "created": x.Created, "last_seen": x.LastSeen,
			"expires": x.Expires, "ip": x.IP, "ua": x.UA, "current": x.Hash == cur})
	}
	writeJSON(w, 200, out)
}

func (a *App) apiRevokeSession(w http.ResponseWriter, r *http.Request) {
	_, s := sessionFrom(r)
	if !a.sessions.destroyPub(s.User, r.PathValue("sid")) {
		apiError(w, 404, "Session not found")
		return
	}
	secEvent(r.Context(), "session_revoked", "user", s.User, "ip", a.clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiRevokeOthers(w http.ResponseWriter, r *http.Request) {
	secret, s := sessionFrom(r)
	n := a.sessions.destroyUser(s.User, hashSecret(secret))
	secEvent(r.Context(), "sessions_revoked", "user", s.User, "ip", a.clientIP(r), "count", n)
	writeJSON(w, 200, map[string]any{"ok": true, "closed": n})
}
