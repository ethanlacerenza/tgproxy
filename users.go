// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// User is a console account. All users share the same role (administrator).
type User struct {
	Username          string   `json:"username"`
	PasswordHash      string   `json:"password_hash"`
	TOTPSecretEnc     string   `json:"totp_secret_enc,omitempty"`
	TOTPLastStep      int64    `json:"totp_last_step,omitempty"`
	RecoveryCodes     []string `json:"recovery_codes,omitempty"` // HMACs of the codes still unused
	Disabled          bool     `json:"disabled,omitempty"`
	MustChangePw      bool     `json:"must_change_password,omitempty"`
	CreatedAt         float64  `json:"created_at"`
	PasswordChangedAt float64  `json:"password_changed_at"`
	LastLoginAt       float64  `json:"last_login_at,omitempty"`
	LastLoginIP       string   `json:"last_login_ip,omitempty"`
	FailedCount       int      `json:"failed_count,omitempty"`
	FailedSince       int      `json:"failed_since_login,omitempty"` // failed attempts since the last successful sign-in
	LockoutCount      int      `json:"lockout_count,omitempty"`
	LockedUntil       float64  `json:"locked_until,omitempty"`
	EnrollBy          float64  `json:"enroll_by,omitempty"`           // deadline for setting up MFA
	SessionsValidFrom float64  `json:"sessions_valid_from,omitempty"` // sessions opened earlier are invalid
}

func (u *User) mfaEnrolled() bool { return u.TOTPSecretEnc != "" }

var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)

func normUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// UserStore keeps users in data/users.json. CLI commands may change the file
// while the service runs, so every operation takes a file lock, reloads the
// file if it changed, applies the change and writes it back.
type UserStore struct {
	mu       sync.Mutex
	path     string
	lockPath string
	vault    *Vault
	cfg      *Config
	users    map[string]*User
	modTime  time.Time
	size     int64
	// attempts on unknown usernames get the same lockout logic, so responses
	// do not reveal which accounts exist
	ghosts map[string]*User
}

func newUserStore(path string, v *Vault, cfg *Config) *UserStore {
	return &UserStore{path: path, lockPath: path + ".lock", vault: v, cfg: cfg,
		users: map[string]*User{}, ghosts: map[string]*User{}}
}

func (s *UserStore) load() error {
	return s.tx(func() (bool, error) { return false, nil })
}

// tx runs fn holding the cross-process lock, with data fresh from disk.
// When fn returns true the file is rewritten.
func (s *UserStore) tx(fn func() (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lk, err := lockFile(s.lockPath, true)
	if err != nil {
		return fmt.Errorf("users lock: %w", err)
	}
	defer lk.Unlock()
	if err := s.reloadLocked(); err != nil {
		return err
	}
	changed, err := fn()
	if err != nil || !changed {
		return err
	}
	return s.saveLocked()
}

func (s *UserStore) reloadLocked() error {
	st, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if st.ModTime().Equal(s.modTime) && st.Size() == s.size {
		return nil
	}
	var list []*User
	if err := readJSONFile(s.path, &list); err != nil {
		return fmt.Errorf("reading %s: %w", s.path, err)
	}
	m := map[string]*User{}
	for _, u := range list {
		m[u.Username] = u
	}
	s.users, s.modTime, s.size = m, st.ModTime(), st.Size()
	return nil
}

func (s *UserStore) saveLocked() error {
	list := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })
	if err := writeJSONFile(s.path, list); err != nil {
		return err
	}
	if st, err := os.Stat(s.path); err == nil {
		s.modTime, s.size = st.ModTime(), st.Size()
	}
	return nil
}

func (s *UserStore) count() int {
	n := 0
	_ = s.tx(func() (bool, error) { n = len(s.users); return false, nil })
	return n
}

func (s *UserStore) get(name string) (User, bool) {
	var out User
	var ok bool
	_ = s.tx(func() (bool, error) {
		if u := s.users[normUsername(name)]; u != nil {
			out, ok = *u, true
		}
		return false, nil
	})
	return out, ok
}

func (s *UserStore) list() []User {
	out := []User{}
	_ = s.tx(func() (bool, error) {
		for _, u := range s.users {
			out = append(out, *u)
		}
		return false, nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// update modifies an existing user and saves.
func (s *UserStore) update(name string, fn func(u *User) error) error {
	return s.tx(func() (bool, error) {
		u := s.users[normUsername(name)]
		if u == nil {
			return false, errors.New("no such user")
		}
		cp := *u
		if err := fn(&cp); err != nil {
			return false, err
		}
		*u = cp
		return true, nil
	})
}

func (s *UserStore) add(name, password string, mustChange bool) error {
	name = normUsername(name)
	if !usernameRe.MatchString(name) {
		return errors.New("invalid username: 3-32 characters, lowercase letters, digits, . _ -")
	}
	if err := checkPasswordPolicy(password); err != nil {
		return err
	}
	h, err := hashPassword(password)
	if err != nil {
		return err
	}
	return s.tx(func() (bool, error) {
		if s.users[name] != nil {
			return false, errors.New("a user with this name already exists")
		}
		now := nowF()
		s.users[name] = &User{Username: name, PasswordHash: h, CreatedAt: now, PasswordChangedAt: now,
			MustChangePw: mustChange, EnrollBy: now + s.cfg.EnrollWindow.Seconds()}
		return true, nil
	})
}

func (s *UserStore) remove(name string) error {
	return s.tx(func() (bool, error) {
		name = normUsername(name)
		if s.users[name] == nil {
			return false, errors.New("no such user")
		}
		delete(s.users, name)
		return true, nil
	})
}

// sessionValid reports whether a session is still valid: the user exists, is
// enabled, and the session was opened strictly after the last revocation (CLI
// password change, MFA reset...). A tie counts as revoked: timestamps have
// millisecond resolution, and failing closed is the safe side.
func (s *UserStore) sessionValid(name string, created float64) (User, bool) {
	u, ok := s.get(name)
	return u, ok && !u.Disabled && created > u.SessionsValidFrom
}

// ---------------------------------------------------------------- lockout

// lockedFor reports whether the account (or unknown username) is locked, and for how long.
func (s *UserStore) lockedFor(name string) time.Duration {
	var d time.Duration
	_ = s.tx(func() (bool, error) {
		u := s.users[name]
		if u == nil {
			u = s.ghosts[name]
		}
		if u != nil && u.LockedUntil > 0 {
			if left := time.Duration((u.LockedUntil - nowF()) * float64(time.Second)); left > 0 {
				d = left.Round(time.Second)
			}
		}
		return false, nil
	})
	return d
}

// recordFailure counts a failure (password or MFA code). After LOGIN_MAX_FAILURES
// consecutive failures the account locks for LOCKOUT_MINUTES, doubling on each
// later lock up to LOCKOUT_MAX_MINUTES.
func (s *UserStore) recordFailure(name string) (locked time.Duration) {
	_ = s.tx(func() (bool, error) {
		u := s.users[name]
		real := u != nil
		if !real {
			if len(s.ghosts) > 10000 {
				s.ghosts = map[string]*User{}
			}
			if u = s.ghosts[name]; u == nil {
				u = &User{Username: name}
				s.ghosts[name] = u
			}
		}
		u.FailedCount++
		u.FailedSince++
		if u.FailedCount >= s.cfg.LoginMaxFail {
			u.LockoutCount++
			d := time.Duration(float64(s.cfg.LockoutBase) * math.Pow(2, float64(min(u.LockoutCount-1, 16))))
			if d > s.cfg.LockoutMax {
				d = s.cfg.LockoutMax
			}
			u.LockedUntil = nowF() + d.Seconds()
			u.FailedCount = 0
			locked = d
		}
		return real, nil
	})
	return locked
}

func (s *UserStore) recordSuccess(name, ip string) (failedSince int, prevLogin float64, prevIP string) {
	_ = s.tx(func() (bool, error) {
		u := s.users[name]
		if u == nil {
			return false, nil
		}
		failedSince, prevLogin, prevIP = u.FailedSince, u.LastLoginAt, u.LastLoginIP
		u.FailedCount, u.FailedSince, u.LockoutCount, u.LockedUntil = 0, 0, 0, 0
		u.LastLoginAt, u.LastLoginIP = nowF(), ip
		return true, nil
	})
	return
}

func (s *UserStore) unlock(name string) error {
	return s.update(name, func(u *User) error {
		u.FailedCount, u.LockoutCount, u.LockedUntil = 0, 0, 0
		return nil
	})
}

// checkPassword verifies the password and always spends one hash worth of
// time, even when the user does not exist.
func (s *UserStore) checkPassword(name, pw string) (User, bool) {
	u, exists := s.get(name)
	hash := u.PasswordHash
	if !exists || hash == "" {
		hash = dummyHash()
	}
	ok, rehash := verifyPassword(pw, hash)
	if !exists || u.Disabled {
		return User{}, false
	}
	if ok && rehash {
		if h, err := hashPassword(pw); err == nil {
			_ = s.update(name, func(x *User) error { x.PasswordHash = h; return nil })
		}
	}
	return u, ok
}

func (s *UserStore) setPassword(name, pw string) error {
	if err := checkPasswordPolicy(pw); err != nil {
		return err
	}
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	return s.update(name, func(u *User) error {
		if ok, _ := verifyPassword(pw, u.PasswordHash); ok {
			return fmt.Errorf("%w: it must differ from the current one", errPassword)
		}
		u.PasswordHash, u.PasswordChangedAt, u.MustChangePw = h, nowF(), false
		return nil
	})
}

// ---------------------------------------------------------------- MFA

// checkTOTP verifies a code and prevents its reuse (across processes too).
func (s *UserStore) checkTOTP(name, code string) bool {
	ok := false
	_ = s.tx(func() (bool, error) {
		u := s.users[name]
		if u == nil || u.TOTPSecretEnc == "" {
			return false, nil
		}
		secret, err := s.vault.Open("totp:"+u.Username, u.TOTPSecretEnc)
		if err != nil {
			return false, nil
		}
		step := verifyTOTP(secret, code, time.Now(), u.TOTPLastStep)
		if step < 0 {
			return false, nil
		}
		u.TOTPLastStep, ok = step, true
		return true, nil
	})
	return ok
}

// useRecoveryCode consumes a recovery code and returns how many are left.
func (s *UserStore) useRecoveryCode(name, code string) (bool, int) {
	if len(normRecovery(code)) != 10 {
		return false, 0
	}
	h := s.vault.recoveryHash(name, code)
	ok, left := false, 0
	_ = s.tx(func() (bool, error) {
		u := s.users[name]
		if u == nil {
			return false, nil
		}
		idx := -1
		for i, c := range u.RecoveryCodes {
			if subtle.ConstantTimeCompare([]byte(c), []byte(h)) == 1 {
				idx = i
			}
		}
		left = len(u.RecoveryCodes)
		if idx < 0 {
			return false, nil
		}
		u.RecoveryCodes = append(u.RecoveryCodes[:idx:idx], u.RecoveryCodes[idx+1:]...)
		ok, left = true, len(u.RecoveryCodes)
		return true, nil
	})
	return ok, left
}

func (s *UserStore) newRecoveryHashes(name string) ([]string, []string) {
	codes := newRecoveryCodes()
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = s.vault.recoveryHash(name, c)
	}
	return codes, hashes
}

// enrollMFA stores the secret (already verified with a code) and issues new recovery codes.
func (s *UserStore) enrollMFA(name, secret string, step int64) ([]string, error) {
	enc, err := s.vault.Seal("totp:"+name, secret)
	if err != nil {
		return nil, err
	}
	codes, hashes := s.newRecoveryHashes(name)
	err = s.update(name, func(u *User) error {
		u.TOTPSecretEnc, u.TOTPLastStep, u.RecoveryCodes, u.EnrollBy = enc, step, hashes, 0
		return nil
	})
	return codes, err
}

func (s *UserStore) regenerateRecovery(name string) ([]string, error) {
	codes, hashes := s.newRecoveryHashes(name)
	return codes, s.update(name, func(u *User) error { u.RecoveryCodes = hashes; return nil })
}

// resetMFA (CLI): the user sets up MFA again at the next sign-in, and all of
// their open sessions are invalidated.
func (s *UserStore) resetMFA(name string) error {
	return s.update(name, func(u *User) error {
		u.TOTPSecretEnc, u.TOTPLastStep, u.RecoveryCodes = "", 0, nil
		u.EnrollBy = nowF() + s.cfg.EnrollWindow.Seconds()
		u.SessionsValidFrom = nowF()
		return nil
	})
}
