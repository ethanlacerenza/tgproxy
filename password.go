// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 eth3rn5l

package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// argon2id parameters (RFC 9106, second recommended option, with lower p for
// small VPSs). They are stored in every hash, so they can be raised later and
// old hashes are upgraded at the next sign-in.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB = 64 MiB
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

const (
	passwordMinLen = 12
	passwordMaxLen = 128
)

// At most 4 hashes in parallel (4 x 64 MiB): a burst of sign-ins cannot exhaust RAM.
var argonSem = make(chan struct{}, 4)

func hashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	argonSem <- struct{}{}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	<-argonSem
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// verifyPassword compares in constant time. needsRehash is true when the hash
// uses parameters different from the current ones.
func verifyPassword(pw, encoded string) (ok, needsRehash bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, false
	}
	var ver int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &ver); err != nil || ver != argon2.Version {
		return false, false
	}
	var m uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || m > 1<<21 || t > 20 {
		return false, false
	}
	b64 := base64.RawStdEncoding
	salt, err1 := b64.DecodeString(parts[4])
	want, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 || len(want) > 128 {
		return false, false
	}
	argonSem <- struct{}{}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want))) // 1 <= len(want) <= 128 checked above
	<-argonSem
	ok = subtle.ConstantTimeCompare(got, want) == 1
	return ok, ok && (m != argonMemory || t != argonTime || p != argonThreads || len(want) != argonKeyLen)
}

// dummyHash makes sign-ins for unknown users take the same time, so response
// times do not reveal which usernames exist.
var (
	dummyOnce sync.Once
	dummyVal  string
)

func dummyHash() string {
	dummyOnce.Do(func() {
		h, err := hashPassword(randToken(16))
		if err != nil {
			panic(err)
		}
		dummyVal = h
	})
	return dummyVal
}

var errPassword = errors.New("password")

// checkPasswordPolicy enforces length limits only (12-128 characters, NIST SP
// 800-63B): what to choose within them is up to each user.
func checkPasswordPolicy(pw string) error {
	n := utf8.RuneCountInString(pw)
	switch {
	case !utf8.ValidString(pw):
		return fmt.Errorf("%w: it contains invalid characters", errPassword)
	case n < passwordMinLen:
		return fmt.Errorf("%w: it needs at least %d characters (you typed %d)", errPassword, passwordMinLen, n)
	case n > passwordMaxLen:
		return fmt.Errorf("%w: it can be at most %d characters", errPassword, passwordMaxLen)
	}
	for _, r := range pw {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: it contains control characters", errPassword)
		}
	}
	return nil
}
